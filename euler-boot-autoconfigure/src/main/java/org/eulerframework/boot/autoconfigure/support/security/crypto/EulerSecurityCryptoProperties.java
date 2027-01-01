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

import org.eulerframework.security.jwk.JwkStatus;
import org.eulerframework.security.jwk.ManagedJwkRepository;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.Assert;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Configuration properties for the {@code euler-security-crypto} data-encryption
 * domain under prefix {@code euler.security.crypto}, separated into two
 * orthogonal concerns:
 * <ul>
 *   <li>{@link #getEncryption() encryption}: active data-encryption policy
 *       ({@code enabled}, {@code alg}, {@code kid}).</li>
 *   <li>{@link #getJwk() jwk}: keystore configuration symmetric with
 *       {@code euler.security.oauth2.authorizationserver.jwk} ({@code keys},
 *       {@code jdbc.table-name}, {@code cache-ttl}).</li>
 * </ul>
 *
 * <p>Shared KEK envelope protection for local JDBC keystores lives under
 * {@code euler.security.jwk.vault.master-keys}.
 *
 * <pre>{@code
 * euler:
 *   security:
 *     crypto:
 *       encryption:                           # default data-encryption policy (InMemory active policy or managed insert-if-absent seed)
 *         enabled: true                       # false (default, plaintext JOSE "none" mode) | true
 *         alg: A256GCM                        # optional when kid is specified; validated against kid's alg
 *         kid: dev
 *       jwk:
 *         cache-ttl: 5s                       # optional override; inherits euler.security.jwk.vault.cache-ttl
 *         seed-mode: insert-if-absent         # insert-if-absent (default) | upsert
 *         jdbc:
 *           table-name: crypto_key
 *         keys:                               # local keys (InMemory init or ManagedJwkRepository bootstrap seed)
 *           dev:
 *             kid: dev
 *             alg: A256GCM
 *             status: ACTIVE
 *             key-file: file:///app/crypto/dev.key
 *             properties:
 *               passphrase: dev
 * }</pre>
 */
@ConfigurationProperties(prefix = EulerSecurityCryptoProperties.PREFIX)
public class EulerSecurityCryptoProperties {

    public static final String PREFIX = "euler.security.crypto";

    /**
     * Default data-encryption policy configuration. Defaults to
     * {@code enabled = false} (plaintext mode via {@code PlainJoseTextEncryptor}) so
     * unconfigured applications start without requiring keys or encryption
     * tables. When a {@code SettingStore} bean is active and
     * {@code enabled = true}, serves as an {@code insert-if-absent} bootstrap
     * seed.
     */
    private final Encryption encryption = new Encryption();

    /**
     * Data-encryption keystore configuration ({@code keys}, {@code jdbc},
     * {@code cache-ttl}), symmetric with
     * {@code euler.security.oauth2.authorizationserver.jwk}.
     */
    private final Jwk jwk = new Jwk();

    public Encryption getEncryption() {
        return encryption;
    }

    public Jwk getJwk() {
        return jwk;
    }

    public static class Jwk {

        /**
         * Optional Guava {@code expireAfterWrite} TTL override for the crypto
         * {@code ManagedJwkRepository} and
         * {@code SettingStoreDataEncryptionPolicySource}. When unset, inherits
         * {@code euler.security.jwk.vault.cache-ttl} (default 5s).
         */
        private Duration cacheTtl;

        /**
         * Strategy applied when bootstrapping {@link #keys} into a backing
         * {@code JwkManageService} at startup. Defaults to
         * {@link ManagedJwkRepository.SeedMode#INSERT_IF_ABSENT} so runtime
         * administrative changes (such as rotating or retiring a key) are
         * preserved across restarts.
         */
        private ManagedJwkRepository.SeedMode seedMode = ManagedJwkRepository.SeedMode.INSERT_IF_ABSENT;

        /**
         * JDBC store settings used when {@code JdbcJwkManageService} is active.
         */
        private final Jdbc jdbc = new Jdbc();

        /**
         * Flat map of pre-configured cryptographic key definitions keyed by an
         * opaque logical profile-override id. Used to initialize
         * {@code InMemoryJwkRepository} or perform bootstrap seeding through
         * {@code ManagedJwkRepository} according to {@link #seedMode}.
         */
        private final Map<String, KeyDefinition> keys = new LinkedHashMap<>();

        public Duration getCacheTtl() {
            return cacheTtl;
        }

        public void setCacheTtl(Duration cacheTtl) {
            this.cacheTtl = cacheTtl;
        }

        public ManagedJwkRepository.SeedMode getSeedMode() {
            return seedMode;
        }

        public void setSeedMode(ManagedJwkRepository.SeedMode seedMode) {
            Assert.notNull(seedMode, "'seed-mode' must not be null");
            this.seedMode = seedMode;
        }

        public Jdbc getJdbc() {
            return jdbc;
        }

        public Map<String, KeyDefinition> getKeys() {
            return keys;
        }
    }

    public static class Jdbc {

        public static final String DEFAULT_TABLE_NAME = "crypto_key";

        private String tableName = DEFAULT_TABLE_NAME;

        public String getTableName() {
            return tableName;
        }

        public void setTableName(String tableName) {
            Assert.hasText(tableName, "'table-name' must not be blank");
            this.tableName = tableName;
        }
    }

    public static class KeyDefinition {

        private String kid;
        private String alg;
        private JwkStatus status = JwkStatus.ACTIVE;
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

        public JwkStatus getStatus() {
            return status;
        }

        public void setStatus(JwkStatus status) {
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
