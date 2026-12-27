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
import org.eulerframework.security.crypto.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.DataEncryptionSpec;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.JwkRepository;
import org.eulerframework.security.kms.DataEncryptionManageService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

/**
 * Unified adapter bridging any active {@link DataEncryptionManageService} bean
 * (whether backed by {@code euler-setting} or a custom user implementation)
 * onto {@link DataEncryptionPolicySource} via
 * {@link DataEncryptionManageService#toPolicySource(DataEncryptionSpec, Duration)}.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(DataEncryptionManageService.class)
class EulerSecurityCryptoKmsPolicyConfiguration {

    @Bean
    @ConditionalOnMissingBean(DataEncryptionPolicySource.class)
    @ConditionalOnBean(DataEncryptionManageService.class)
    DataEncryptionPolicySource managedCryptoDataEncryptionPolicySource(
            DataEncryptionManageService dataEncryptionManageService,
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
            JwkRepository jwkRepository,
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
            ObjectProvider<JwkManageService> jwkManageServiceProvider,
            EulerSecurityCryptoProperties properties,
            ObjectProvider<EulerSecurityKmsProperties> kmsPropertiesProvider) {
        // JwkRepository parameter guarantees bootstrap key seeding finishes before encryption policy seeding
        DataEncryptionSpec initialSpec = EulerSecurityCryptoRepositoryConfiguration.resolveInitialManagedSpec(
                properties.getEncryption(), jwkRepository, jwkManageServiceProvider.getIfAvailable());
        Duration cacheTtl = EulerSecurityKmsProperties.resolveCacheTtl(
                properties.getJwk().getCacheTtl(),
                kmsPropertiesProvider.getIfAvailable());
        return dataEncryptionManageService.toPolicySource(initialSpec, cacheTtl);
    }
}
