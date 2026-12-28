/*
 * Copyright 2013-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.eulerframework.boot.autoconfigure.support.security.crypto;

import org.eulerframework.boot.autoconfigure.support.security.kms.EulerSecurityKmsProperties;
import org.eulerframework.security.jwk.InMemoryJwkRepository;
import org.eulerframework.security.jwk.JwkEntry;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.JwkRepository;
import org.eulerframework.security.jwk.ManagedJwkRepository;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ResourceLoader;

import java.util.List;

/**
 * Bean-driven {@code cryptoJwkRepository} auto-configuration depending
 * exclusively on {@code euler-security-crypto} (zero {@code euler-security-kms}
 * dependency), strictly isolated by bean name so peer keystores (such as
 * {@code oauth2JwkManageService} / {@code oauth2JwkRepository}) never interfere:
 * <ul>
 *   <li>If a custom {@code cryptoJwkRepository} bean is already registered,
 *       both defaults back off.</li>
 *   <li>Otherwise, if a {@code cryptoJwkManageService} bean is present (either
 *       auto-configured by {@code euler-security-kms} or supplied by a custom
 *       KMS implementation), wires {@link ManagedJwkRepository}.</li>
 *   <li>Otherwise, falls back to {@link InMemoryJwkRepository}.</li>
 * </ul>
 */
@Configuration(proxyBeanMethods = false)
class EulerSecurityCryptoRepositoryConfiguration {

    @Bean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
    @ConditionalOnMissingBean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
    @ConditionalOnBean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
    JwkRepository managedCryptoJwkRepository(
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
            JwkManageService jwkManageService,
            EulerSecurityCryptoProperties properties,
            ObjectProvider<EulerSecurityKmsProperties> kmsPropertiesProvider,
            ResourceLoader resourceLoader) {
        List<JwkEntry> initialEntries = EulerSecurityCryptoAutoConfiguration
                .parseConfiguredKeyEntries(properties.getJwk().getKeys(), resourceLoader);
        return new ManagedJwkRepository(
                jwkManageService,
                initialEntries,
                properties.getJwk().getSeedMode(),
                EulerSecurityKmsProperties.resolveCacheTtl(
                        properties.getJwk().getCacheTtl(),
                        kmsPropertiesProvider.getIfAvailable()));
    }

    @Bean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
    @ConditionalOnMissingBean(name = {
            EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME,
            EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME
    })
    JwkRepository inMemoryCryptoJwkRepository(EulerSecurityCryptoProperties properties,
                                              ResourceLoader resourceLoader) {
        List<JwkEntry> initialEntries = EulerSecurityCryptoAutoConfiguration
                .parseConfiguredKeyEntries(properties.getJwk().getKeys(), resourceLoader);
        return new InMemoryJwkRepository(initialEntries);
    }
}
