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
package org.eulerframework.boot.security.crypto.autoconfigure;

import com.nimbusds.jose.EncryptionMethod;
import org.eulerframework.security.crypto.encrypt.DelegatingTextEncryptor;
import org.eulerframework.security.crypto.encrypt.JweTextEncryptor;
import org.eulerframework.security.crypto.encrypt.PlainJoseTextEncryptor;
import org.eulerframework.security.crypto.keygen.KeyMaterialLoader;
import org.eulerframework.security.crypto.policy.DataEncryptionPolicySource;
import org.eulerframework.security.jwk.InMemoryJwkRepository;
import org.eulerframework.security.jwk.JwkEntry;
import org.eulerframework.security.jwk.JwkRepository;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ResourceLoader;
import org.springframework.security.crypto.encrypt.TextEncryptor;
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
 * no {@code euler.security.crypto.*} properties or custom management beans are
 * declared), this configuration defaults to plaintext in-memory mode:
 * {@link InMemoryJwkRepository} and {@link PlainJoseTextEncryptor} are active while no
 * persistent key-management or encryption-policy management beans are created.
 *
 * <p>Bean-driven architectural layout:
 * <ul>
 *   <li><b>Key management</b>: isolated under bean names
 *       {@value #CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME} and
 *       {@value #CRYPTO_JWK_REPOSITORY_BEAN_NAME} so multiple domain keystores
 *       (such as OAuth2's {@code oauth2JwkManageService} /
 *       {@code oauth2JwkRepository}) never cross-wire. When
 *       {@code euler.security.jwk.vault.master-keys} is configured (or a custom
 *       {@code JwkProtector} bean is supplied) alongside {@code JdbcOperations},
 *       automatically wires {@code JdbcJwkManageService} targeting
 *       {@code crypto_key}. Whenever a {@value #CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME}
 *       bean is present (built-in JDBC or custom KMS),
 *       {@code ManagedJwkRepository} bridges it onto
 *       {@value #CRYPTO_JWK_REPOSITORY_BEAN_NAME}; otherwise
 *       {@link InMemoryJwkRepository} is wired (and both back off if the
 *       application supplies its own {@value #CRYPTO_JWK_REPOSITORY_BEAN_NAME}
 *       bean).</li>
 *   <li><b>Data encryption policy</b>: decoupled from {@link JwkRepository};
 *       whenever a {@code SettingStore} bean is present (e.g.
 *       {@code JdbcSettingStore}, {@code InMemorySettingStore}, or a custom
 *       store), wires {@code SettingStoreDataEncryptionPolicySource} directly
 *       against {@code SettingStore} with {@code insert-if-absent} bootstrap
 *       seeding of {@code euler.security.crypto.encryption}; otherwise falls
 *       back to {@code InMemoryDataEncryptionPolicySource}.</li>
 *   <li><b>Web administration</b>: configured independently in the Servlet web
 *       layer by {@code EulerSecurityCryptoWebAutoConfiguration}
 *       ({@code euler.security.web.endpoint.crypto}) and
 *       {@code EulerSecurityJwkWebAutoConfiguration}
 *       ({@code euler.security.web.endpoint.jwk}).</li>
 * </ul>
 */
@AutoConfiguration(
        afterName = {
                "org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration",
                "org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration",
                "org.eulerframework.boot.setting.autoconfigure.EulerSettingAutoConfiguration",
                "org.eulerframework.boot.security.jwk.vault.autoconfigure.EulerSecurityJwkVaultAutoConfiguration"
        }
)
@ConditionalOnClass({TextEncryptor.class, DelegatingTextEncryptor.class})
@EnableConfigurationProperties(EulerSecurityCryptoProperties.class)
@Import({
        EulerSecurityCryptoJdbcConfiguration.class,
        EulerSecurityCryptoRepositoryConfiguration.class,
        EulerSecurityCryptoPolicyConfiguration.class
})
public class EulerSecurityCryptoAutoConfiguration {

    public static final String CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME = "cryptoJwkManageService";
    public static final String CRYPTO_JWK_REPOSITORY_BEAN_NAME = "cryptoJwkRepository";
    public static final String CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME = "cryptoTextEncryptor";

    private static final String JWK_KEYS_PREFIX = EulerSecurityCryptoProperties.PREFIX + ".jwk.keys";

    @Bean(name = CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME)
    @ConditionalOnMissingBean(name = CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME)
    public TextEncryptor cryptoTextEncryptor(
            DataEncryptionPolicySource policySource,
            @Qualifier(CRYPTO_JWK_REPOSITORY_BEAN_NAME) JwkRepository jwkRepository) {
        Map<String, TextEncryptor> encryptors = new LinkedHashMap<>();
        encryptors.put(PlainJoseTextEncryptor.ALGORITHM, new PlainJoseTextEncryptor());
        for (EncryptionMethod method : JweTextEncryptor.SUPPORTED_ENCRYPTION_METHODS) {
            encryptors.put(method.getName(), new JweTextEncryptor(method, jwkRepository));
        }
        return new DelegatingTextEncryptor(policySource, encryptors, jwkRepository);
    }

    static List<JwkEntry> parseConfiguredKeyEntries(
            Map<String, EulerSecurityCryptoProperties.KeyDefinition> keys,
            ResourceLoader resourceLoader) {
        if (keys.isEmpty()) {
            return List.of();
        }
        Map<String, String> logicalIdByKid = new LinkedHashMap<>();
        List<JwkEntry> entries = new ArrayList<>(keys.size());

        for (Map.Entry<String, EulerSecurityCryptoProperties.KeyDefinition> entry : keys.entrySet()) {
            String logicalId = entry.getKey();
            EulerSecurityCryptoProperties.KeyDefinition def = entry.getValue();
            if (!StringUtils.hasText(def.getKid())) {
                throw new IllegalStateException(
                        JWK_KEYS_PREFIX + "." + logicalId + ".kid is required");
            }
            if (!StringUtils.hasText(def.getAlg())) {
                throw new IllegalStateException(
                        JWK_KEYS_PREFIX + "." + logicalId + ".alg is required");
            }
            if (def.getStatus() == null) {
                throw new IllegalStateException(
                        JWK_KEYS_PREFIX + "." + logicalId + ".status must not be null");
            }
            String previousLogicalId = logicalIdByKid.put(def.getKid(), logicalId);
            if (previousLogicalId != null) {
                throw new IllegalStateException(
                        JWK_KEYS_PREFIX + ": duplicate kid '" + def.getKid()
                                + "' across entries (" + previousLogicalId + ", " + logicalId
                                + ") — kid must be globally unique");
            }

            String canonicalAlg = def.getAlg().toUpperCase(Locale.ROOT);
            byte[] material = KeyMaterialLoader.load(canonicalAlg, def.getKid(),
                    def.getKeyFile(), def.getProperties(), resourceLoader);
            entries.add(new JwkEntry(canonicalAlg, def.getKid(), material, def.getStatus()));
        }
        return entries;
    }
}
