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

import com.nimbusds.jose.EncryptionMethod;
import org.eulerframework.boot.autoconfigure.support.security.kms.EulerSecurityKmsProperties;
import org.eulerframework.security.crypto.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.DataEncryptionSpec;
import org.eulerframework.security.crypto.JweDataCipher;
import org.eulerframework.security.jwk.InMemoryJwkRepository;
import org.eulerframework.security.jwk.JwkEntry;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.JwkRepository;
import org.eulerframework.security.jwk.ManagedJwk;
import org.eulerframework.security.jwk.ManagedJwkRepository;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ResourceLoader;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Bean-driven {@code cryptoJwkRepository} and fallback
 * {@link DataEncryptionPolicySource} auto-configuration depending exclusively on
 * {@code euler-security-crypto} (zero {@code euler-security-kms} dependency),
 * strictly isolated by bean name so peer keystores (such as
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

    private static final Set<String> SUPPORTED_JWE_ALGS = JweDataCipher.SUPPORTED_ENCRYPTION_METHODS.stream()
            .map(m -> m.getName().toUpperCase(Locale.ROOT))
            .collect(Collectors.toUnmodifiableSet());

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

    @Bean
    @ConditionalOnMissingBean(DataEncryptionPolicySource.class)
    DataEncryptionPolicySource inMemoryCryptoDataEncryptionPolicySource(
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
            JwkRepository jwkRepository,
            EulerSecurityCryptoProperties properties) {
        DataEncryptionSpec spec = resolveInMemorySpec(properties.getEncryption(), jwkRepository);
        return () -> spec;
    }

    static DataEncryptionSpec resolveInitialManagedSpec(
            EulerSecurityCryptoProperties.Encryption encryption,
            JwkRepository jwkRepository,
            JwkManageService jwkManageService) {
        if (!encryption.isEnabled()) {
            return DataEncryptionSpec.DISABLED;
        }
        String kid = encryption.getKid();
        if (!StringUtils.hasText(kid)) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.kid is required when " + EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.enabled=true");
        }
        String configuredAlg = encryption.getAlg();
        if (StringUtils.hasText(configuredAlg)) {
            return DataEncryptionSpec.enabled(configuredAlg, kid);
        }
        if (jwkManageService != null) {
            ManagedJwk key = jwkManageService.loadJwkByKid(kid);
            if (key != null && StringUtils.hasText(key.getAlg())) {
                return DataEncryptionSpec.enabled(key.getAlg(), kid);
            }
        }
        JwkEntry entry = jwkRepository.getJwk(kid);
        return DataEncryptionSpec.enabled(entry.alg(), entry.kid());
    }

    private static DataEncryptionSpec resolveInMemorySpec(
            EulerSecurityCryptoProperties.Encryption encryption,
            JwkRepository jwkRepository) {
        if (!encryption.isEnabled()) {
            return DataEncryptionSpec.DISABLED;
        }
        String kid = encryption.getKid();
        if (!StringUtils.hasText(kid)) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.kid is required when " + EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.enabled=true");
        }
        // Fail fast at startup if the configured kid does not exist or is not ACTIVE
        JwkEntry entry = jwkRepository.getJwk(kid);
        if (!entry.isActive()) {
            throw new IllegalStateException("Key '" + kid + "' has status " + entry.status()
                    + " and cannot be used as active data-encryption key");
        }
        String keyAlg = entry.alg().toUpperCase(Locale.ROOT);
        if (!SUPPORTED_JWE_ALGS.contains(keyAlg)) {
            throw new IllegalStateException("Key '" + kid + "' uses unsupported data-encryption algorithm '"
                    + keyAlg + "'; supported: " + JweDataCipher.SUPPORTED_ENCRYPTION_METHODS.stream()
                    .map(EncryptionMethod::getName).toList());
        }
        if (StringUtils.hasText(encryption.getAlg())
                && !keyAlg.equalsIgnoreCase(encryption.getAlg())) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.alg '" + encryption.getAlg() + "' does not match key '"
                    + kid + "' algorithm '" + keyAlg + "'");
        }
        return DataEncryptionSpec.enabled(keyAlg, entry.kid());
    }
}
