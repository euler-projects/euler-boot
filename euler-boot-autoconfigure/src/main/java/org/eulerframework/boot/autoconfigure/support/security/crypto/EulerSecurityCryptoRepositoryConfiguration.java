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

import org.eulerframework.security.crypto.InMemoryKeyRepository;
import org.eulerframework.security.crypto.KeyEntry;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyRepository;
import org.eulerframework.security.crypto.ManagedKeyRepository;
import org.eulerframework.security.crypto.PlainDataCipher;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.StringUtils;

import java.util.List;

@Configuration(proxyBeanMethods = false)
class EulerSecurityCryptoRepositoryConfiguration {

    @Bean
    @ConditionalOnMissingBean(KeyRepository.class)
    @ConditionalOnBean(KeyManageService.class)
    KeyRepository managedCryptoKeyRepository(KeyManageService keyManageService,
                                             EulerSecurityCryptoProperties properties) {
        List<KeyEntry> initialEntries = EulerSecurityCryptoAutoConfiguration
                .parseConfiguredKeyEntries(properties.getKeys(), false);
        return new ManagedKeyRepository(
                keyManageService,
                initialEntries,
                properties.getCacheTtl());
    }

    @Bean
    @ConditionalOnMissingBean({KeyRepository.class, KeyManageService.class})
    KeyRepository inMemoryCryptoKeyRepository(EulerSecurityCryptoProperties properties) {
        String primaryAlg = properties.getPrimaryAlg();
        boolean requirePrimary = StringUtils.hasText(primaryAlg)
                && !PlainDataCipher.ALGORITHM.equalsIgnoreCase(primaryAlg);
        List<KeyEntry> initialEntries = EulerSecurityCryptoAutoConfiguration
                .parseConfiguredKeyEntries(properties.getKeys(), requirePrimary);
        InMemoryKeyRepository repository = new InMemoryKeyRepository(initialEntries);
        if (requirePrimary) {
            // Fail fast at startup if the configured write algorithm has no primary key
            repository.getPrimaryKey(primaryAlg);
        }
        return repository;
    }
}
