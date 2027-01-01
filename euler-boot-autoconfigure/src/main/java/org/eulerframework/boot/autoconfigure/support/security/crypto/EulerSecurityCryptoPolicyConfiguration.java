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
import org.eulerframework.boot.autoconfigure.support.security.jwk.vault.EulerSecurityJwkVaultProperties;
import org.eulerframework.boot.autoconfigure.support.setting.EulerSettingProperties;
import org.eulerframework.security.crypto.encrypt.JweTextEncryptor;
import org.eulerframework.security.crypto.policy.DataEncryptionPolicy;
import org.eulerframework.security.crypto.policy.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.policy.InMemoryDataEncryptionPolicySource;
import org.eulerframework.security.crypto.policy.SettingStoreDataEncryptionPolicySource;
import org.eulerframework.security.jwk.JwkMetadata;
import org.eulerframework.security.jwk.JwkRepository;
import org.eulerframework.security.jwk.JwkStatus;
import org.eulerframework.setting.SettingStore;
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
 * Bean-driven auto-configuration for {@link DataEncryptionPolicySource}:
 * <ul>
 *   <li>If the application declares its own {@link DataEncryptionPolicySource}
 *       bean, both built-in defaults back off.</li>
 *   <li>Otherwise, when {@code euler-setting} is on the classpath and a
 *       {@link SettingStore} bean is present, wires
 *       {@link SettingStoreDataEncryptionPolicySource} directly against
 *       {@link SettingStore} (with {@code insert-if-absent} seeding of
 *       {@code euler.security.crypto.encryption}).</li>
 *   <li>Otherwise, falls back to {@link InMemoryDataEncryptionPolicySource}.</li>
 * </ul>
 */
@Configuration(proxyBeanMethods = false)
class EulerSecurityCryptoPolicyConfiguration {

    private static final Set<String> SUPPORTED_JWE_ALGS = JweTextEncryptor.SUPPORTED_ENCRYPTION_METHODS.stream()
            .map(m -> m.getName().toUpperCase(Locale.ROOT))
            .collect(Collectors.toUnmodifiableSet());

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({SettingStore.class, SettingStoreDataEncryptionPolicySource.class})
    static class SettingStorePolicyConfiguration {

        @Bean
        @ConditionalOnBean(SettingStore.class)
        @ConditionalOnMissingBean(DataEncryptionPolicySource.class)
        DataEncryptionPolicySource settingStoreCryptoDataEncryptionPolicySource(
                SettingStore settingStore,
                @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
                JwkRepository jwkRepository,
                EulerSecurityCryptoProperties properties,
                ObjectProvider<EulerSettingProperties> settingPropertiesProvider,
                ObjectProvider<EulerSecurityJwkVaultProperties> vaultPropertiesProvider) {
            // JwkRepository parameter guarantees bootstrap key seeding finishes before encryption policy seeding
            Duration cacheTtl = resolveCacheTtl(
                    properties, settingPropertiesProvider.getIfAvailable(), vaultPropertiesProvider.getIfAvailable());
            SettingStoreDataEncryptionPolicySource policySource =
                    new SettingStoreDataEncryptionPolicySource(settingStore, cacheTtl);
            DataEncryptionPolicy initialPolicy = resolveInitialPolicy(properties.getEncryption(), jwkRepository);
            if (initialPolicy.enabled()) {
                policySource.initializeIfAbsent(initialPolicy);
            }
            return policySource;
        }

        private static Duration resolveCacheTtl(EulerSecurityCryptoProperties cryptoProperties,
                                                EulerSettingProperties settingProperties,
                                                EulerSecurityJwkVaultProperties vaultProperties) {
            if (settingProperties != null && settingProperties.getCacheTtl() != null) {
                return settingProperties.getCacheTtl();
            }
            return EulerSecurityJwkVaultProperties.resolveCacheTtl(
                    cryptoProperties.getJwk().getCacheTtl(), vaultProperties);
        }
    }

    @Bean
    @ConditionalOnMissingBean(DataEncryptionPolicySource.class)
    DataEncryptionPolicySource inMemoryCryptoDataEncryptionPolicySource(
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
            JwkRepository jwkRepository,
            EulerSecurityCryptoProperties properties) {
        DataEncryptionPolicy initialPolicy = resolveInitialPolicy(properties.getEncryption(), jwkRepository);
        return new InMemoryDataEncryptionPolicySource(initialPolicy);
    }

    private static DataEncryptionPolicy resolveInitialPolicy(
            EulerSecurityCryptoProperties.Encryption encryption,
            JwkRepository jwkRepository) {
        if (!encryption.isEnabled()) {
            return DataEncryptionPolicy.DISABLED;
        }
        String kid = encryption.getKid();
        if (!StringUtils.hasText(kid)) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.kid is required when " + EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.enabled=true");
        }
        // Fail fast at startup if the configured kid does not exist, is not ACTIVE, or uses an unsupported algorithm
        JwkMetadata key = jwkRepository.getMetadata(kid);
        if (key == null) {
            throw new IllegalStateException("No key registered with kid '" + kid + "'");
        }
        if (key.getStatus() != JwkStatus.ACTIVE) {
            throw new IllegalStateException("Key '" + kid + "' has status " + key.getStatus()
                    + " and cannot be used as active data-encryption key");
        }
        if (Boolean.FALSE.equals(key.getHasPrivate())) {
            throw new IllegalStateException("Key '" + kid
                    + "' does not contain secret key material and cannot be used as active data-encryption key");
        }
        String rawAlg = key.getAlg();
        if (!StringUtils.hasText(rawAlg)) {
            throw new IllegalStateException("Key '" + kid + "' has no algorithm metadata");
        }
        String keyAlg = rawAlg.toUpperCase(Locale.ROOT);
        if (!SUPPORTED_JWE_ALGS.contains(keyAlg)) {
            throw new IllegalStateException("Key '" + kid + "' uses unsupported data-encryption algorithm '"
                    + keyAlg + "'; supported: " + JweTextEncryptor.SUPPORTED_ENCRYPTION_METHODS.stream()
                    .map(EncryptionMethod::getName).toList());
        }
        if (StringUtils.hasText(encryption.getAlg())
                && !keyAlg.equalsIgnoreCase(encryption.getAlg())) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.alg '" + encryption.getAlg() + "' does not match key '"
                    + kid + "' algorithm '" + keyAlg + "'");
        }
        return DataEncryptionPolicy.enabled(keyAlg, kid);
    }
}
