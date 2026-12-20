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

import org.eulerframework.security.crypto.JdbcKeyManageService;
import org.eulerframework.security.crypto.KeyStatus;
import org.eulerframework.security.crypto.ManagedKeyRepository;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Configuration properties for the {@code euler-security-crypto} key-management
 * and data-encryption stack under prefix {@code euler.security.crypto}.
 *
 * <pre>{@code
 * euler:
 *   security:
 *     crypto:
 *       storage: in-memory                    # in-memory (default) | jdbc
 *       cache-ttl: 5s
 *       master-keys:                          # required when storage=jdbc (supports multi-KEK rotation)
 *         m2025:
 *           kid: master-2025
 *           primary: false
 *           key-file: /app/crypto/master-2025.key
 *         m2026:
 *           kid: master-2026
 *           primary: true
 *           key-file: /app/crypto/master-2026.key
 *           properties:
 *             passphrase: dev                 # dev-only fallback via SHA-256
 *       jdbc:
 *         table-name: crypto_key
 *       keys:                                 # general-purpose keys (InMemory init or ManagedKeyRepository insert-if-absent seed)
 *         dev:
 *           kid: dev
 *           alg: A256GCM
 *           status: ACTIVE
 *           key-file: /abs/path
 *           properties:
 *             passphrase: dev
 *       encryption:                           # default data-encryption policy (InMemory active policy or JDBC insert-if-absent seed)
 *         enabled: true                       # false (default, plaintext JOSE "none" mode) | true
 *         alg: A256GCM                        # optional when kid is specified; validated against kid's alg
 *         kid: dev
 * }</pre>
 */
@ConfigurationProperties(prefix = EulerSecurityCryptoProperties.PREFIX)
public class EulerSecurityCryptoProperties {

    public static final String PREFIX = "euler.security.crypto";

    /**
     * Default backing store when no custom {@code KeyManageService} bean is
     * declared: {@link StorageType#IN_MEMORY} (default) or
     * {@link StorageType#JDBC}.
     */
    private StorageType storage = StorageType.IN_MEMORY;

    /**
     * Guava {@code expireAfterWrite} TTL used by {@link ManagedKeyRepository}
     * and {@code ManagedDataEncryptionPolicySource}.
     */
    private Duration cacheTtl = ManagedKeyRepository.DEFAULT_CACHE_TTL;

    /**
     * Root Master Keys (KEKs) used by {@code JweKeyProtector} to wrap and
     * unwrap persisted keys when {@code storage=jdbc}. Multiple entries allow
     * zero-downtime KEK rotation (exactly one entry must have
     * {@code primary: true} for new wraps while non-primary {@code ACTIVE}
     * entries remain eligible to unwrap historical keys until
     * {@code POST <base-path>/keys/rewrap} migrates them).
     */
    private final Map<String, MasterKeyDefinition> masterKeys = new LinkedHashMap<>();

    /**
     * JDBC store settings used when {@code storage=jdbc}.
     */
    private final Jdbc jdbc = new Jdbc();

    /**
     * Flat map of pre-configured cryptographic key definitions keyed by an
     * opaque logical profile-override id. Used to initialize
     * {@code InMemoryKeyRepository} or perform {@code insert-if-absent}
     * bootstrap seeding through {@link ManagedKeyRepository}.
     */
    private final Map<String, KeyDefinition> keys = new LinkedHashMap<>();

    /**
     * Default data-encryption policy configuration. Defaults to
     * {@code enabled = false} (plaintext mode via {@code PlainDataCipher}) so
     * unconfigured applications start without requiring keys or encryption
     * tables. When {@code storage=jdbc} and {@code enabled=true}, serves as an
     * {@code insert-if-absent} bootstrap seed for
     * {@code JdbcDataEncryptionManageService}.
     */
    private final Encryption encryption = new Encryption();

    public StorageType getStorage() {
        return storage;
    }

    public void setStorage(StorageType storage) {
        this.storage = storage;
    }

    public Duration getCacheTtl() {
        return cacheTtl;
    }

    public void setCacheTtl(Duration cacheTtl) {
        this.cacheTtl = cacheTtl;
    }

    public Map<String, MasterKeyDefinition> getMasterKeys() {
        return masterKeys;
    }

    public Jdbc getJdbc() {
        return jdbc;
    }

    public Map<String, KeyDefinition> getKeys() {
        return keys;
    }

    public Encryption getEncryption() {
        return encryption;
    }

    public enum StorageType {
        IN_MEMORY,
        JDBC
    }

    public static class MasterKeyDefinition {

        private String kid;
        private KeyStatus status = KeyStatus.ACTIVE;
        private boolean primary;
        private String keyFile;
        private Map<String, String> properties = Collections.emptyMap();

        public String getKid() {
            return kid;
        }

        public void setKid(String kid) {
            this.kid = kid;
        }

        public KeyStatus getStatus() {
            return status;
        }

        public void setStatus(KeyStatus status) {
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

    public static class Jdbc {

        private String tableName = JdbcKeyManageService.DEFAULT_TABLE_NAME;

        public String getTableName() {
            return tableName;
        }

        public void setTableName(String tableName) {
            this.tableName = tableName;
        }
    }

    public static class KeyDefinition {

        private String kid;
        private String alg;
        private KeyStatus status = KeyStatus.ACTIVE;
        private String keyFile;
        private Map<String, String> properties = Collections.emptyMap();

        public String getKid() {
            return kid;
        }

        public void setKid(String kid) {
            this.kid = kid;
        }

        public String getAlg() {
            return alg;
        }

        public void setAlg(String alg) {
            this.alg = alg;
        }

        public KeyStatus getStatus() {
            return status;
        }

        public void setStatus(KeyStatus status) {
            this.status = status;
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

    public static class Encryption {

        private boolean enabled = false;
        private String alg;
        private String kid;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getAlg() {
            return alg;
        }

        public void setAlg(String alg) {
            this.alg = alg;
        }

        public String getKid() {
            return kid;
        }

        public void setKid(String kid) {
            this.kid = kid;
        }
    }
}
