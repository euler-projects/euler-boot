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

import org.eulerframework.security.jwk.JwkStatus;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Configuration properties for the built-in JWK Vault protection infrastructure
 * under prefix {@code euler.security.jwk.vault}.
 *
 * <p>Provides shared Key Encryption Key (KEK) protection
 * ({@link #getMasterKeys() master-keys}) for all local persisted JWK stores
 * (such as {@code crypto_key} and {@code oauth2_jwk}) as well as the default
 * cache TTL inherited by vault-backed repositories. Deployments using pure
 * in-memory keys or an external remote KMS omit {@code master-keys} entirely.
 *
 * <pre>{@code
 * euler:
 *   security:
 *     jwk:
 *       vault:
 *         cache-ttl: 5s
 *         master-keys:
 *           m2025:
 *             kid: master-2025
 *             primary: false
 *             key-file: /app/crypto/master-2025.key
 *           m2026:
 *             kid: master-2026
 *             primary: true
 *             key-file: /app/crypto/master-2026.key
 *             properties:
 *               passphrase: dev                 # dev-only fallback via SHA-256
 * }</pre>
 */
@ConfigurationProperties(prefix = EulerSecurityJwkVaultProperties.PREFIX)
public class EulerSecurityJwkVaultProperties {

    public static final String PREFIX = "euler.security.jwk.vault";
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofSeconds(5);

    /**
     * Default Guava {@code expireAfterWrite} TTL inherited by
     * {@code ManagedJwkRepository} and
     * {@code SettingStoreDataEncryptionPolicySource} unless overridden by a domain
     * keystore's own {@code cache-ttl}.
     */
    private Duration cacheTtl = DEFAULT_CACHE_TTL;

    /**
     * Root Master Keys (KEKs) used by {@code JweJwkProtector} to wrap and
     * unwrap locally persisted keys across all JWK stores. Configuring at least
     * one entry (with exactly one {@code primary: true}) wires a
     * {@code JwkProtector} bean and enables JDBC-backed key management
     * automatically when {@code JdbcOperations} is present. Multiple entries
     * allow zero-downtime KEK rotation until historical keys are rewrapped.
     */
    private final Map<String, MasterKeyDefinition> masterKeys = new LinkedHashMap<>();

    public Duration getCacheTtl() {
        return cacheTtl;
    }

    public void setCacheTtl(Duration cacheTtl) {
        this.cacheTtl = cacheTtl;
    }

    public Map<String, MasterKeyDefinition> getMasterKeys() {
        return masterKeys;
    }

    /**
     * Resolves the effective cache TTL using a domain-specific override first,
     * then {@code euler.security.jwk.vault.cache-ttl}, and finally
     * {@link #DEFAULT_CACHE_TTL}.
     */
    public static Duration resolveCacheTtl(Duration override, EulerSecurityJwkVaultProperties vaultProperties) {
        if (override != null) {
            return override;
        }
        if (vaultProperties != null && vaultProperties.getCacheTtl() != null) {
            return vaultProperties.getCacheTtl();
        }
        return DEFAULT_CACHE_TTL;
    }

    public static class MasterKeyDefinition {

        private String kid;
        private JwkStatus status = JwkStatus.ACTIVE;
        private boolean primary;
        private String keyFile;
        private Map<String, String> properties = Collections.emptyMap();

        public String getKid() {
            return kid;
        }

        public void setKid(String kid) {
            this.kid = kid;
        }

        public JwkStatus getStatus() {
            return status;
        }

        public void setStatus(JwkStatus status) {
            this.status = status;
        }

        public boolean isPrimary() {
            return primary;
        }

        public void setPrimary(boolean primary) {
            this.primary = primary;
        }

        public String getKeyFile() {
            return keyFile;
        }

        public void setKeyFile(String keyFile) {
            this.keyFile = keyFile;
        }

        public Map<String, String> getProperties() {
            return properties;
        }

        public void setProperties(Map<String, String> properties) {
            this.properties = properties;
        }
    }
}
