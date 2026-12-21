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
import org.eulerframework.security.crypto.DataEncryptionManageService;
import org.eulerframework.security.crypto.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.DefaultKeyMaterialGenerator;
import org.eulerframework.security.crypto.DelegatingDataCipher;
import org.eulerframework.security.crypto.InMemoryKeyRepository;
import org.eulerframework.security.crypto.JdbcKeyManageService;
import org.eulerframework.security.crypto.JweDataCipher;
import org.eulerframework.security.crypto.KeyEntry;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyMaterialGenerator;
import org.eulerframework.security.crypto.KeyMaterialLoader;
import org.eulerframework.security.crypto.KeyRepository;
import org.eulerframework.security.crypto.ManagedKeyRepository;
import org.eulerframework.security.crypto.PlainDataCipher;
import org.eulerframework.security.crypto.setting.SettingDataEncryptionManageService;
import org.eulerframework.security.crypto.web.CryptoKeyManagementController;
import org.eulerframework.security.crypto.web.DataEncryptionManagementController;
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

/**
 * Auto-configuration for the {@code euler-security-crypto} decoupled
 * key-management and data-encryption stack under {@code euler.security.crypto}.
 *
 * <p>Out of the box (when {@code euler-security-crypto} is on the classpath and
 * no {@code euler.security.crypto.*} properties are declared), this
 * configuration defaults to plaintext mode ({@code storage=in-memory},
 * {@code encryption.enabled=false}): neither {@link KeyManageService} nor
 * {@link DataEncryptionManageService} nor encryption is activated, while
 * {@link DataCipher} remains injectable via {@link PlainDataCipher}.
 *
 * <p>Architectural layout:
 * <ul>
 *   <li><b>Key management</b>: when {@code euler.security.crypto.storage=jdbc},
 *       wires {@code KeyProtector} (supporting multi-KEK rotation via
 *       {@code euler.security.crypto.master-keys}) and pure-JDBC
 *       {@link JdbcKeyManageService} as the default {@link KeyManageService},
 *       bridged onto {@link KeyRepository} via {@link ManagedKeyRepository}
 *       (otherwise {@link InMemoryKeyRepository} is used).</li>
 *   <li><b>Data encryption policy</b>: decoupled from {@link KeyRepository};
 *       whenever {@code euler-setting}'s {@code SettingService} and a
 *       {@link KeyManageService} are active (via {@code euler.setting.storage=jdbc}
 *       or any custom {@code SettingStore} bean), wires
 *       {@link SettingDataEncryptionManageService} with Guava TTL caching and
 *       {@code insert-if-absent} bootstrap seeding of
 *       {@code euler.security.crypto.encryption}.</li>
 *   <li><b>Web administration</b>: when
 *       {@code euler.security.web.endpoint.crypto.enabled=true} in a Servlet
 *       web application, exposes {@link CryptoKeyManagementController} at
 *       {@code <base-path>/keys} and {@link DataEncryptionManagementController}
 *       at {@code <base-path>/encryption}, protected by
 *       {@code euler.security.web.endpoint.crypto.authorities}.</li>
 * </ul>
 */
@AutoConfiguration(
        afterName = {
                "org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration",
                "org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration"
        }
)
@ConditionalOnClass(DataCipher.class)
@EnableConfigurationProperties({
        EulerSecurityCryptoProperties.class,
        EulerSecurityCryptoEndpointProperties.class
})
@Import({
        EulerSecurityCryptoProtectorConfiguration.class,
        EulerSecurityCryptoJdbcConfiguration.class,
        EulerSecurityCryptoSettingConfiguration.class,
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
    public DataCipher cryptoDataCipher(DataEncryptionPolicySource policySource,
                                       KeyRepository keyRepository) {
        Map<String, DataCipher> ciphers = new LinkedHashMap<>();
        ciphers.put(PlainDataCipher.ALGORITHM, new PlainDataCipher());
        for (EncryptionMethod method : JweDataCipher.SUPPORTED_ENCRYPTION_METHODS) {
            ciphers.put(method.getName(), new JweDataCipher(method, keyRepository));
        }
        return new DelegatingDataCipher(policySource, ciphers, keyRepository);
    }

    static List<KeyEntry> parseConfiguredKeyEntries(
            Map<String, EulerSecurityCryptoProperties.KeyDefinition> keys) {
        if (keys.isEmpty()) {
            return List.of();
        }
        Map<String, String> logicalIdByKid = new LinkedHashMap<>();
        List<KeyEntry> entries = new ArrayList<>(keys.size());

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

            String canonicalAlg = def.getAlg().toUpperCase(Locale.ROOT);
            byte[] material = KeyMaterialLoader.load(canonicalAlg, def.getKid(),
                    def.getKeyFile(), def.getProperties());
            entries.add(new KeyEntry(canonicalAlg, def.getKid(), material, def.getStatus()));
        }
        return entries;
    }
}
