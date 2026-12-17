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

import org.eulerframework.security.crypto.KeyStatus;
import org.eulerframework.security.crypto.ManagedKeyRepository;
import org.eulerframework.security.crypto.PlainDataCipher;
import org.eulerframework.security.crypto.jdbc.JdbcKeyManageService;
import org.eulerframework.security.crypto.web.CryptoKeyManagementController;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Configuration properties for the {@code euler-security-crypto} data-encryption
 * and key-management stack under prefix {@code euler.security.crypto}.
 *
 * <pre>{@code
 * euler:
 *   security:
 *     crypto:
 *       storage: in-memory                    # in-memory (default) | jdbc
 *       primary-alg: A256GCM                  # JWA EncryptionMethod (e.g. A256GCM) or JOSE "none"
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
 *       endpoint:
 *         enabled: false
 *         base-path: /admin/api/crypto/keys
 *       keys:                                 # initial seed DEKs (InMemory init or ManagedKeyRepository insert-if-absent seed)
 *         dev:
 *           kid: dev
 *           alg: A256GCM
 *           status: ACTIVE
 *           primary: true
 *           key-file: /abs/path
 *           properties:
 *             passphrase: dev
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
     * JOSE / JWA algorithm identifier used for new writes. Defaults to
     * {@link PlainDataCipher#ALGORITHM} ({@code "none"}, RFC 7515 Unsecured JOSE
     * {@code PlainObject}) so unconfigured applications start in plaintext mode
     * without requiring key material or a {@code KeyManageService}. May be set
     * to a JWA symmetric content encryption algorithm such as {@code "A256GCM"},
     * {@code "A128GCM"}, or {@code "A256CBC-HS512"}. Matched case-insensitively.
     */
    private String primaryAlg = PlainDataCipher.ALGORITHM;

    /**
     * Guava {@code expireAfterWrite} TTL used by {@link ManagedKeyRepository}.
     */
    private Duration cacheTtl = ManagedKeyRepository.DEFAULT_CACHE_TTL;

    /**
     * Root Master Keys (KEKs) used by {@code JweKeyProtector} to wrap and
     * unwrap persisted DEKs when {@code storage=jdbc}. Multiple entries allow
     * zero-downtime KEK rotation (exactly one entry must have
     * {@code primary: true} for new wraps while non-primary {@code ACTIVE}
     * entries remain eligible to unwrap historical DEKs until {@code POST /rewrap}
     * migrates them).
     */
    private final Map<String, MasterKeyDefinition> masterKeys = new LinkedHashMap<>();

    /**
     * JDBC store settings used when {@code storage=jdbc}.
     */
    private final Jdbc jdbc = new Jdbc();

    /**
     * Administrative REST endpoint settings.
     */
    private final Endpoint endpoint = new Endpoint();

    /**
     * Flat map of pre-configured encryption key definitions keyed by an opaque
     * logical profile-override id. Used to initialize {@code InMemoryKeyRepository}
     * or perform {@code insert-if-absent} bootstrap seeding through
     * {@link ManagedKeyRepository}.
     */
    private final Map<String, KeyDefinition> keys = new LinkedHashMap<>();

    public StorageType getStorage() {
        return storage;
    }

    public void setStorage(StorageType storage) {
        this.storage = storage;
    }

    public String getPrimaryAlg() {
        return primaryAlg;
    }

    public void setPrimaryAlg(String primaryAlg) {
        this.primaryAlg = primaryAlg;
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

    public Endpoint getEndpoint() {
        return endpoint;
    }

    public Map<String, KeyDefinition> getKeys() {
        return keys;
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

    public static class Endpoint {

        private boolean enabled = false;
        private String basePath = CryptoKeyManagementController.DEFAULT_BASE_PATH;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getBasePath() {
            return basePath;
        }

        public void setBasePath(String basePath) {
            this.basePath = basePath;
        }
    }

    public static class KeyDefinition {

        private String kid;
        private String alg;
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
