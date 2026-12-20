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
import org.eulerframework.security.crypto.DataCipher;
import org.eulerframework.security.crypto.DefaultKeyMaterialGenerator;
import org.eulerframework.security.crypto.DelegatingDataCipher;
import org.eulerframework.security.crypto.InMemoryKeyRepository;
import org.eulerframework.security.crypto.JweDataCipher;
import org.eulerframework.security.crypto.KeyEntry;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyMaterialGenerator;
import org.eulerframework.security.crypto.KeyMaterialLoader;
import org.eulerframework.security.crypto.KeyRepository;
import org.eulerframework.security.crypto.KeyStatus;
import org.eulerframework.security.crypto.ManagedKeyRepository;
import org.eulerframework.security.crypto.PlainDataCipher;
import org.eulerframework.security.crypto.jdbc.JdbcKeyManageService;
import org.eulerframework.security.crypto.web.CryptoKeyManagementController;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Auto-configuration for the {@code euler-security-crypto} key-management and
 * data-encryption stack under {@code euler.security.crypto}.
 *
 * <p>Out of the box (when {@code euler-security-crypto} is on the classpath and
 * no {@code euler.security.crypto.*} properties are declared), this
 * configuration defaults to plaintext mode ({@code storage=in-memory},
 * {@code primary-alg=none}): neither {@link KeyManageService} nor encryption is
 * activated, while {@link DataCipher} remains injectable via
 * {@link PlainDataCipher}.
 *
 * <p>Architectural layout (aligned with {@code EulerOAuth2AuthorizationServerJwkConfiguration}
 * and {@code EulerAuthorizationServerSecurityConfiguration#registeredClientRepository}):
 * <ul>
 *   <li>When {@code euler.security.crypto.storage=jdbc}, wires {@code KeyProtector}
 *       (supporting multi-KEK rotation via {@code euler.security.crypto.master-keys})
 *       and {@link JdbcKeyManageService} as the default {@link KeyManageService}.</li>
 *   <li>Whenever a {@link KeyManageService} bean is present (either the default
 *       {@link JdbcKeyManageService} or a custom application service), a
 *       {@link ManagedKeyRepository} bridges it onto {@link KeyRepository} with
 *       Guava {@code LoadingCache} caching and {@code insert-if-absent}
 *       bootstrap seeding of {@code euler.security.crypto.keys}.</li>
 *   <li>When no {@link KeyManageService} bean is present, an
 *       {@link InMemoryKeyRepository} is initialized directly from
 *       {@code euler.security.crypto.keys}.</li>
 *   <li>When {@code euler.security.web.endpoint.crypto.enabled=true} in a
 *       Servlet web application, exposes crypto administrative sub-controllers
 *       under {@code <base-path>/...} (such as {@link CryptoKeyManagementController}
 *       at {@code <base-path>/keys} when a {@link KeyManageService} bean is
 *       present) and enforces {@code euler.security.web.endpoint.crypto.authorities}
 *       (default {@code ["root", "admin"]}) across the entire {@code base-path}
 *       and {@code base-path/**} namespace.</li>
 * </ul>
 */
@AutoConfiguration(
        afterName = {
                "org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration",
                "org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration",
                "org.springframework.boot.autoconfigure.transaction.TransactionAutoConfiguration",
                "org.springframework.boot.transaction.autoconfigure.TransactionAutoConfiguration"
        }
)
@ConditionalOnClass(DataCipher.class)
@EnableConfigurationProperties({
        EulerSecurityCryptoProperties.class,
        EulerSecurityCryptoEndpointProperties.class
})
@Import({
        EulerSecurityCryptoJdbcConfiguration.class,
        EulerSecurityCryptoRepositoryConfiguration.class,
        EulerSecurityCryptoWebConfiguration.class,
        EulerSecurityCryptoSecurityConfiguration.class
})
public class EulerSecurityCryptoAutoConfiguration {

    private static final String PROPERTY_PREFIX = EulerSecurityCryptoProperties.PREFIX;

    @Bean
    @ConditionalOnMissingBean
    public KeyMaterialGenerator cryptoKeyMaterialGenerator() {
        return new DefaultKeyMaterialGenerator();
    }

    @Bean
    @ConditionalOnMissingBean(DataCipher.class)
    public DataCipher cryptoDataCipher(EulerSecurityCryptoProperties properties,
                                       ObjectProvider<KeyRepository> keyRepositoryProvider) {
        String primaryAlg = properties.getPrimaryAlg();
        if (!StringUtils.hasText(primaryAlg)) {
            throw new IllegalStateException(PROPERTY_PREFIX + ".primary-alg is required");
        }
        KeyRepository keyRepository = new LazyBeanKeyRepository(keyRepositoryProvider);

        Map<String, DataCipher> ciphers = new LinkedHashMap<>();
        ciphers.put(PlainDataCipher.ALGORITHM, new PlainDataCipher());
        for (EncryptionMethod method : JweDataCipher.SUPPORTED_ENCRYPTION_METHODS) {
            ciphers.put(method.getName(), new JweDataCipher(method, keyRepository));
        }
        return new DelegatingDataCipher(primaryAlg, ciphers, keyRepository);
    }

    static List<KeyEntry> parseConfiguredKeyEntries(
            Map<String, EulerSecurityCryptoProperties.KeyDefinition> keys,
            boolean requirePrimaryPerAlg) {
        if (keys.isEmpty()) {
            return List.of();
        }
        Map<String, String> logicalIdByKid = new LinkedHashMap<>();
        for (Map.Entry<String, EulerSecurityCryptoProperties.KeyDefinition> entry : keys.entrySet()) {
            String logicalId = entry.getKey();
            EulerSecurityCryptoProperties.KeyDefinition def = entry.getValue();
            if (!StringUtils.hasText(def.getKid())) {
                throw new IllegalStateException(
                        PROPERTY_PREFIX + ".keys." + logicalId + ".kid is required");
            }
            if (!StringUtils.hasText(def.getAlg())) {
                throw new IllegalStateException(
                        PROPERTY_PREFIX + ".keys." + logicalId + ".alg is required");
            }
            if (def.getStatus() == null) {
                throw new IllegalStateException(
                        PROPERTY_PREFIX + ".keys." + logicalId + ".status must not be null");
            }
            String previousLogicalId = logicalIdByKid.put(def.getKid(), logicalId);
            if (previousLogicalId != null) {
                throw new IllegalStateException(
                        PROPERTY_PREFIX + ".keys: duplicate kid '" + def.getKid()
                                + "' across entries (" + previousLogicalId + ", " + logicalId
                                + ") — kid must be globally unique");
            }
        }

        Map<String, List<Map.Entry<String, EulerSecurityCryptoProperties.KeyDefinition>>> byAlg =
                keys.entrySet().stream()
                        .collect(Collectors.groupingBy(
                                e -> normalizeAlg(e.getValue().getAlg()),
                                LinkedHashMap::new,
                                Collectors.toList()));

        List<KeyEntry> entries = new ArrayList<>(keys.size());
        for (Map.Entry<String, List<Map.Entry<String, EulerSecurityCryptoProperties.KeyDefinition>>> algGroup
                : byAlg.entrySet()) {
            String alg = algGroup.getKey();
            List<Map.Entry<String, EulerSecurityCryptoProperties.KeyDefinition>> groupEntries = algGroup.getValue();
            List<Map.Entry<String, EulerSecurityCryptoProperties.KeyDefinition>> primaries = groupEntries.stream()
                    .filter(e -> e.getValue().isPrimary())
                    .toList();
            if (requirePrimaryPerAlg && primaries.isEmpty()) {
                throw new IllegalStateException(
                        PROPERTY_PREFIX + ".keys: algorithm '" + alg
                                + "' has no entry with 'primary: true' — exactly one is required");
            }
            if (primaries.size() > 1) {
                String duplicateIds = primaries.stream()
                        .map(Map.Entry::getKey)
                        .collect(Collectors.joining(", "));
                throw new IllegalStateException(
                        PROPERTY_PREFIX + ".keys: algorithm '" + alg
                                + "' has multiple entries with 'primary: true' (" + duplicateIds
                                + ") — at most one is allowed");
            }
            for (Map.Entry<String, EulerSecurityCryptoProperties.KeyDefinition> entry : groupEntries) {
                String logicalId = entry.getKey();
                EulerSecurityCryptoProperties.KeyDefinition def = entry.getValue();
                if (def.isPrimary() && def.getStatus() != KeyStatus.ACTIVE) {
                    throw new IllegalStateException(
                            PROPERTY_PREFIX + ".keys." + logicalId
                                    + ": primary key must have status ACTIVE, got " + def.getStatus());
                }
                byte[] material = KeyMaterialLoader.load(def.getAlg(), def.getKid(),
                        def.getKeyFile(), def.getProperties());
                entries.add(new KeyEntry(alg, def.getKid(), material, def.getStatus(), def.isPrimary()));
            }
        }
        return entries;
    }

    private static String normalizeAlg(String alg) {
        return alg == null ? "" : alg.toUpperCase(Locale.ROOT);
    }
}
