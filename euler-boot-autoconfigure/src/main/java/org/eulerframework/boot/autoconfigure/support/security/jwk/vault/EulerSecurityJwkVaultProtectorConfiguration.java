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
package org.eulerframework.boot.autoconfigure.support.security.jwk.vault;

import org.eulerframework.security.crypto.keygen.KeyMaterialLoader;
import org.eulerframework.security.jwk.InMemoryJwkRepository;
import org.eulerframework.security.jwk.JwkEntry;
import org.eulerframework.security.jwk.JwkStatus;
import org.eulerframework.security.jwk.vault.JweJwkProtector;
import org.eulerframework.security.jwk.vault.JwkProtector;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ResourceLoader;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Wires {@link JwkProtector} whenever {@code euler.security.jwk.vault.master-keys}
 * is configured, providing shared KEK envelope protection for all local
 * persistent JWK vaults (such as {@code crypto_key} and {@code oauth2_jwk}).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(JweJwkProtector.class)
@Conditional(OnMasterKeysConfiguredCondition.class)
class EulerSecurityJwkVaultProtectorConfiguration {

    private record ParsedMasterKeys(List<JwkEntry> entries, String wrappingMasterKid) {
    }

    @Bean
    @ConditionalOnMissingBean(JwkProtector.class)
    JwkProtector jwkVaultProtector(EulerSecurityJwkVaultProperties properties, ResourceLoader resourceLoader) {
        ParsedMasterKeys parsed = parseConfiguredMasterKeyEntries(properties.getMasterKeys(), resourceLoader);
        return new JweJwkProtector(new InMemoryJwkRepository(parsed.entries()), parsed.wrappingMasterKid());
    }

    private static ParsedMasterKeys parseConfiguredMasterKeyEntries(
            Map<String, EulerSecurityJwkVaultProperties.MasterKeyDefinition> masterKeys,
            ResourceLoader resourceLoader) {
        if (masterKeys.isEmpty()) {
            throw new IllegalStateException(EulerSecurityJwkVaultProperties.PREFIX
                    + ".master-keys is required — configure at least one entry with 'primary: true'");
        }
        Map<String, String> logicalIdByKid = new LinkedHashMap<>();
        List<String> primaryLogicalIds = new ArrayList<>();
        String primaryMasterKid = null;
        List<JwkEntry> entries = new ArrayList<>(masterKeys.size());

        for (Map.Entry<String, EulerSecurityJwkVaultProperties.MasterKeyDefinition> entry : masterKeys.entrySet()) {
            String logicalId = entry.getKey();
            EulerSecurityJwkVaultProperties.MasterKeyDefinition def = entry.getValue();
            if (!StringUtils.hasText(def.getKid())) {
                throw new IllegalStateException(
                        EulerSecurityJwkVaultProperties.PREFIX + ".master-keys." + logicalId + ".kid is required");
            }
            if (def.getStatus() == null) {
                throw new IllegalStateException(
                        EulerSecurityJwkVaultProperties.PREFIX + ".master-keys." + logicalId + ".status must not be null");
            }
            String previousLogicalId = logicalIdByKid.put(def.getKid(), logicalId);
            if (previousLogicalId != null) {
                throw new IllegalStateException(
                        EulerSecurityJwkVaultProperties.PREFIX + ".master-keys: duplicate kid '" + def.getKid()
                                + "' across entries (" + previousLogicalId + ", " + logicalId
                                + ") — master kid must be unique");
            }
            if (def.isPrimary()) {
                if (def.getStatus() != JwkStatus.ACTIVE) {
                    throw new IllegalStateException(
                            EulerSecurityJwkVaultProperties.PREFIX + ".master-keys." + logicalId
                                    + ": primary master key must have status ACTIVE, got " + def.getStatus());
                }
                primaryLogicalIds.add(logicalId);
                primaryMasterKid = def.getKid();
            }
            byte[] material = KeyMaterialLoader.load(
                    JweJwkProtector.MASTER_KEY_ALGORITHM,
                    def.getKid(),
                    def.getKeyFile(),
                    def.getProperties(),
                    resourceLoader);
            entries.add(new JwkEntry(
                    JweJwkProtector.MASTER_KEY_ALGORITHM,
                    def.getKid(),
                    material,
                    def.getStatus()));
        }

        if (primaryLogicalIds.isEmpty()) {
            throw new IllegalStateException(EulerSecurityJwkVaultProperties.PREFIX
                    + ".master-keys has no entry with 'primary: true' — exactly one is required");
        }
        if (primaryLogicalIds.size() > 1) {
            throw new IllegalStateException(EulerSecurityJwkVaultProperties.PREFIX
                    + ".master-keys has multiple entries with 'primary: true' ("
                    + String.join(", ", primaryLogicalIds) + ") — exactly one is allowed");
        }
        return new ParsedMasterKeys(entries, primaryMasterKid);
    }
}
