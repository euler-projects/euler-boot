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
import org.eulerframework.security.crypto.JweKeyProtector;
import org.eulerframework.security.crypto.KeyEntry;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyMaterialGenerator;
import org.eulerframework.security.crypto.KeyMaterialLoader;
import org.eulerframework.security.crypto.KeyProtector;
import org.eulerframework.security.crypto.KeyStatus;
import org.eulerframework.security.crypto.jdbc.JdbcKeyManageService;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({JdbcOperations.class, TransactionOperations.class})
@ConditionalOnProperty(prefix = EulerSecurityCryptoProperties.PREFIX, name = "storage", havingValue = "jdbc")
class EulerSecurityCryptoJdbcConfiguration {

    @Bean
    @ConditionalOnMissingBean(KeyProtector.class)
    KeyProtector cryptoKeyProtector(EulerSecurityCryptoProperties properties) {
        List<KeyEntry> masterKeyEntries = parseConfiguredMasterKeyEntries(properties.getMasterKeys());
        return new JweKeyProtector(new InMemoryKeyRepository(masterKeyEntries));
    }

    @Bean
    @ConditionalOnMissingBean(KeyManageService.class)
    KeyManageService jdbcCryptoKeyManageService(JdbcOperations jdbcOperations,
                                                TransactionOperations transactionOperations,
                                                KeyProtector keyProtector,
                                                KeyMaterialGenerator keyMaterialGenerator,
                                                EulerSecurityCryptoProperties properties) {
        return new JdbcKeyManageService(
                jdbcOperations,
                transactionOperations,
                keyProtector,
                keyMaterialGenerator,
                properties.getJdbc().getTableName());
    }

    private static List<KeyEntry> parseConfiguredMasterKeyEntries(
            Map<String, EulerSecurityCryptoProperties.MasterKeyDefinition> masterKeys) {
        if (masterKeys.isEmpty()) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".master-keys is required when storage=jdbc — configure at least one entry with 'primary: true'");
        }
        Map<String, String> logicalIdByKid = new LinkedHashMap<>();
        List<String> primaryLogicalIds = new ArrayList<>();
        List<KeyEntry> entries = new ArrayList<>(masterKeys.size());

        for (Map.Entry<String, EulerSecurityCryptoProperties.MasterKeyDefinition> entry : masterKeys.entrySet()) {
            String logicalId = entry.getKey();
            EulerSecurityCryptoProperties.MasterKeyDefinition def = entry.getValue();
            if (!StringUtils.hasText(def.getKid())) {
                throw new IllegalStateException(
                        EulerSecurityCryptoProperties.PREFIX + ".master-keys." + logicalId + ".kid is required");
            }
            if (def.getStatus() == null) {
                throw new IllegalStateException(
                        EulerSecurityCryptoProperties.PREFIX + ".master-keys." + logicalId + ".status must not be null");
            }
            String previousLogicalId = logicalIdByKid.put(def.getKid(), logicalId);
            if (previousLogicalId != null) {
                throw new IllegalStateException(
                        EulerSecurityCryptoProperties.PREFIX + ".master-keys: duplicate kid '" + def.getKid()
                                + "' across entries (" + previousLogicalId + ", " + logicalId
                                + ") — master kid must be unique");
            }
            if (def.isPrimary()) {
                if (def.getStatus() != KeyStatus.ACTIVE) {
                    throw new IllegalStateException(
                            EulerSecurityCryptoProperties.PREFIX + ".master-keys." + logicalId
                                    + ": primary master key must have status ACTIVE, got " + def.getStatus());
                }
                primaryLogicalIds.add(logicalId);
            }
            byte[] material = KeyMaterialLoader.load(
                    JweKeyProtector.MASTER_KEY_ALGORITHM,
                    def.getKid(),
                    def.getKeyFile(),
                    def.getProperties());
            entries.add(new KeyEntry(
                    JweKeyProtector.MASTER_KEY_ALGORITHM,
                    def.getKid(),
                    material,
                    def.getStatus(),
                    def.isPrimary()));
        }

        if (primaryLogicalIds.isEmpty()) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".master-keys has no entry with 'primary: true' — exactly one is required");
        }
        if (primaryLogicalIds.size() > 1) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".master-keys has multiple entries with 'primary: true' ("
                    + String.join(", ", primaryLogicalIds) + ") — exactly one is required");
        }
        return entries;
    }
}
