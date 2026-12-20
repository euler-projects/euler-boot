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
import org.eulerframework.security.crypto.CryptoKey;
import org.eulerframework.security.crypto.DataEncryptionManageService;
import org.eulerframework.security.crypto.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.DataEncryptionSpec;
import org.eulerframework.security.crypto.InMemoryKeyRepository;
import org.eulerframework.security.crypto.JweDataCipher;
import org.eulerframework.security.crypto.KeyEntry;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyRepository;
import org.eulerframework.security.crypto.ManagedDataEncryptionPolicySource;
import org.eulerframework.security.crypto.ManagedKeyRepository;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

@Configuration(proxyBeanMethods = false)
class EulerSecurityCryptoRepositoryConfiguration {

    private static final Set<String> SUPPORTED_JWE_ALGS = JweDataCipher.SUPPORTED_ENCRYPTION_METHODS.stream()
            .map(m -> m.getName().toUpperCase(Locale.ROOT))
            .collect(Collectors.toUnmodifiableSet());

    @Bean
    @ConditionalOnMissingBean(KeyRepository.class)
    @ConditionalOnBean(KeyManageService.class)
    KeyRepository managedCryptoKeyRepository(KeyManageService keyManageService,
                                             EulerSecurityCryptoProperties properties) {
        List<KeyEntry> initialEntries = EulerSecurityCryptoAutoConfiguration
                .parseConfiguredKeyEntries(properties.getKeys());
        return new ManagedKeyRepository(
                keyManageService,
                initialEntries,
                properties.getCacheTtl());
    }

    @Bean
    @ConditionalOnMissingBean({KeyRepository.class, KeyManageService.class})
    KeyRepository inMemoryCryptoKeyRepository(EulerSecurityCryptoProperties properties) {
        List<KeyEntry> initialEntries = EulerSecurityCryptoAutoConfiguration
                .parseConfiguredKeyEntries(properties.getKeys());
        return new InMemoryKeyRepository(initialEntries);
    }

    @Bean
    @ConditionalOnMissingBean(DataEncryptionPolicySource.class)
    @ConditionalOnBean(DataEncryptionManageService.class)
    DataEncryptionPolicySource managedCryptoDataEncryptionPolicySource(
            DataEncryptionManageService dataEncryptionManageService,
            KeyRepository keyRepository,
            ObjectProvider<KeyManageService> keyManageServiceProvider,
            EulerSecurityCryptoProperties properties) {
        // KeyRepository parameter guarantees bootstrap key seeding finishes before encryption policy seeding
        DataEncryptionSpec initialSpec = resolveInitialManagedSpec(
                properties.getEncryption(), keyRepository, keyManageServiceProvider.getIfAvailable());
        return new ManagedDataEncryptionPolicySource(
                dataEncryptionManageService,
                initialSpec,
                properties.getCacheTtl());
    }

    @Bean
    @ConditionalOnMissingBean({DataEncryptionPolicySource.class, DataEncryptionManageService.class})
    DataEncryptionPolicySource inMemoryCryptoDataEncryptionPolicySource(
            KeyRepository keyRepository,
            EulerSecurityCryptoProperties properties) {
        DataEncryptionSpec spec = resolveInMemorySpec(properties.getEncryption(), keyRepository);
        return () -> spec;
    }

    static DataEncryptionSpec resolveInitialManagedSpec(
            EulerSecurityCryptoProperties.Encryption encryption,
            KeyRepository keyRepository,
            KeyManageService keyManageService) {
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
        if (keyManageService != null) {
            CryptoKey key = keyManageService.loadKeyByKid(kid);
            if (key != null && StringUtils.hasText(key.getAlg())) {
                return DataEncryptionSpec.enabled(key.getAlg(), kid);
            }
        }
        KeyEntry entry = keyRepository.getKey(kid);
        return DataEncryptionSpec.enabled(entry.alg(), entry.kid());
    }

    private static DataEncryptionSpec resolveInMemorySpec(
            EulerSecurityCryptoProperties.Encryption encryption,
            KeyRepository keyRepository) {
        if (!encryption.isEnabled()) {
            return DataEncryptionSpec.DISABLED;
        }
        String kid = encryption.getKid();
        if (!StringUtils.hasText(kid)) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.kid is required when " + EulerSecurityCryptoProperties.PREFIX
                    + ".encryption.enabled=true");
        }
        // Fail fast at startup if the configured kid does not exist or is DISABLED
        KeyEntry entry = keyRepository.getKey(kid);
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
