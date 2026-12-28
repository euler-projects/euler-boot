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
import org.eulerframework.security.crypto.DataEncryptionManageService;
import org.eulerframework.security.crypto.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.DataEncryptionSpec;
import org.eulerframework.security.crypto.JweDataCipher;
import org.eulerframework.security.jwk.JwkEntry;
import org.eulerframework.security.jwk.JwkMetadata;
import org.eulerframework.security.jwk.JwkRepository;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.StringUtils;

import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Auto-configuration for {@link DataEncryptionPolicySource}:
 * <ul>
 *   <li>When a {@link DataEncryptionManageService} bean is active (whether
 *       backed by {@code euler-setting} or a custom implementation), adapts it
 *       via {@link DataEncryptionManageService#toPolicySource(DataEncryptionSpec, Duration)}.</li>
 *   <li>Otherwise, falls back to a static in-memory policy resolved directly
 *       from {@code euler.security.crypto.encryption} and the crypto-dedicated
 *       {@value EulerSecurityCryptoAutoConfiguration#CRYPTO_JWK_REPOSITORY_BEAN_NAME}
 *       bean.</li>
 * </ul>
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(DataEncryptionManageService.class)
class EulerSecurityCryptoPolicyConfiguration {

    private static final Set<String> SUPPORTED_JWE_ALGS = JweDataCipher.SUPPORTED_ENCRYPTION_METHODS.stream()
            .map(m -> m.getName().toUpperCase(Locale.ROOT))
            .collect(Collectors.toUnmodifiableSet());

    @Bean
    @ConditionalOnMissingBean(DataEncryptionPolicySource.class)
    @ConditionalOnBean(DataEncryptionManageService.class)
    DataEncryptionPolicySource managedCryptoDataEncryptionPolicySource(
            DataEncryptionManageService dataEncryptionManageService,
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
            JwkRepository jwkRepository,
            EulerSecurityCryptoProperties properties,
            ObjectProvider<EulerSecurityKmsProperties> kmsPropertiesProvider) {
        // JwkRepository parameter guarantees bootstrap key seeding finishes before encryption policy seeding
        DataEncryptionSpec initialSpec = resolveInitialManagedSpec(properties.getEncryption(), jwkRepository);
        Duration cacheTtl = EulerSecurityKmsProperties.resolveCacheTtl(
                properties.getJwk().getCacheTtl(),
                kmsPropertiesProvider.getIfAvailable());
        return dataEncryptionManageService.toPolicySource(initialSpec, cacheTtl);
    }

    @Bean
    @ConditionalOnMissingBean({DataEncryptionPolicySource.class, DataEncryptionManageService.class})
    DataEncryptionPolicySource inMemoryCryptoDataEncryptionPolicySource(
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
            JwkRepository jwkRepository,
            EulerSecurityCryptoProperties properties) {
        DataEncryptionSpec spec = resolveInMemorySpec(properties.getEncryption(), jwkRepository);
        return () -> spec;
    }

    private static DataEncryptionSpec resolveInitialManagedSpec(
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
        String configuredAlg = encryption.getAlg();
        if (StringUtils.hasText(configuredAlg)) {
            return DataEncryptionSpec.enabled(configuredAlg, kid);
        }
        JwkMetadata key = jwkRepository.getMetadata(kid);
        if (key != null && StringUtils.hasText(key.getAlg())) {
            return DataEncryptionSpec.enabled(key.getAlg(), kid);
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
