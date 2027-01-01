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
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.PlainObject;
import com.nimbusds.jose.jwk.JWK;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletMapping;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.MappingMatch;
import org.eulerframework.boot.autoconfigure.support.security.EulerAuthorizeHttpRequestsCustomizer;
import org.eulerframework.boot.autoconfigure.support.security.crypto.servlet.EulerSecurityCryptoWebAutoConfiguration;
import org.eulerframework.boot.autoconfigure.support.security.jwk.EulerSecurityJwkEndpointProperties;
import org.eulerframework.boot.autoconfigure.support.security.jwk.servlet.EulerSecurityJwkWebAutoConfiguration;
import org.eulerframework.boot.autoconfigure.support.security.jwk.vault.EulerSecurityJwkVaultAutoConfiguration;
import org.eulerframework.boot.autoconfigure.support.security.oauth2.server.EulerOAuth2AuthorizationServerJwkConfiguration;
import org.eulerframework.boot.autoconfigure.support.setting.EulerSettingAutoConfiguration;
import org.eulerframework.security.crypto.policy.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.policy.InMemoryDataEncryptionPolicySource;
import org.eulerframework.security.crypto.policy.SettingStoreDataEncryptionPolicySource;
import org.eulerframework.security.crypto.web.servlet.DataEncryptionManagementEndpoint;
import org.eulerframework.security.jwk.DefaultJwkMetadata;
import org.eulerframework.security.jwk.InMemoryJwkRepository;
import org.eulerframework.security.jwk.JwkEntry;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.JwkMetadata;
import org.eulerframework.security.jwk.JwkRepository;
import org.eulerframework.security.jwk.JwkStatus;
import org.eulerframework.security.jwk.ManagedJwkRepository;
import org.eulerframework.security.jwk.web.servlet.JwkManagementEndpoint;
import org.eulerframework.security.jwk.vault.JdbcJwkManageService;
import org.eulerframework.security.jwk.vault.JwkProtector;
import org.eulerframework.setting.InMemorySettingStore;
import org.eulerframework.setting.JdbcSettingStore;
import org.eulerframework.setting.SettingService;
import org.eulerframework.setting.SettingStore;
import org.junit.Test;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.encrypt.TextEncryptor;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.function.RouterFunction;

import java.lang.reflect.Proxy;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class EulerSecurityCryptoAutoConfigurationTests {

    @Test
    public void defaultsToPlaintextModeWithoutManagementServicesWhenUnconfigured() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBeansOfType(JwkManageService.class).isEmpty());
            assertTrue(ctx.getBean(JwkRepository.class) instanceof InMemoryJwkRepository);
            assertTrue(ctx.getBean(DataEncryptionPolicySource.class) instanceof InMemoryDataEncryptionPolicySource);
            assertFalse(ctx.getBean(DataEncryptionPolicySource.class).getPolicy().enabled());

            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String plainJose = cipher.encrypt("default-plaintext");
            assertNotNull(PlainObject.parse(plainJose));
            assertEquals("default-plaintext", cipher.decrypt(plainJose));
        }
    }

    @Test
    public void wiresDecoupledInMemoryKeyRepositoryAndEncryptionKidPolicy() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.old.kid", "k0",
                    "euler.security.crypto.jwk.keys.old.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.old.properties.passphrase", "old-secret",
                    "euler.security.crypto.jwk.keys.current.kid", "k1",
                    "euler.security.crypto.jwk.keys.current.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.current.properties.passphrase", "new-secret",
                    "euler.security.crypto.encryption.enabled", "true",
                    "euler.security.crypto.encryption.kid", "k1"
            )));
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            JwkRepository jwkRepository = ctx.getBean(JwkRepository.class);
            assertTrue(jwkRepository instanceof InMemoryJwkRepository);
            assertEquals(JwkStatus.ACTIVE, jwkRepository.getJwk(EncryptionMethod.A256GCM.getName(), "k0").status());
            assertEquals(JwkStatus.ACTIVE, jwkRepository.getJwk(EncryptionMethod.A256GCM.getName(), "k1").status());

            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String encrypted = cipher.encrypt("hello-jose-jwe");
            assertEquals("k1", JWEObject.parse(encrypted).getHeader().getKeyID());
            assertEquals("hello-jose-jwe", cipher.decrypt(encrypted));
        }
    }

    @Test
    public void supportsDisabledEncryptionWithoutAnyConfiguredKeys() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.encryption.enabled", "false"
            )));
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String plainJose = cipher.encrypt("dev-plaintext");
            assertNotNull(PlainObject.parse(plainJose));
            assertEquals("dev-plaintext", cipher.decrypt(plainJose));
        }
    }

    @Test
    public void bridgesCustomKeyManageServiceViaManagedKeyRepositoryAndSeedsEntries() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.dev.kid", "seeded-k1",
                    "euler.security.crypto.jwk.keys.dev.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.dev.properties.passphrase", "dev-secret",
                    "euler.security.crypto.encryption.enabled", "true",
                    "euler.security.crypto.encryption.kid", "seeded-k1"
            )));
            ctx.register(CustomKeyManageServiceConfig.class, EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            JwkRepository jwkRepository = ctx.getBean(JwkRepository.class);
            assertTrue(jwkRepository instanceof ManagedJwkRepository);
            assertEquals("seeded-k1", jwkRepository.getJwk("seeded-k1").kid());

            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String ct = cipher.encrypt("bridged");
            assertEquals("seeded-k1", JWEObject.parse(ct).getHeader().getKeyID());
            assertEquals("bridged", cipher.decrypt(ct));
        }
    }

    @Test
    public void bootsCleanlyInMemoryWhenJdbcAndSettingAreAbsentFromClasspath() throws ParseException {
        ClassLoader withoutJdbc = new ClassLoader(getClass().getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.startsWith("org.springframework.jdbc.")) {
                    throw new ClassNotFoundException(name);
                }
                return super.loadClass(name, resolve);
            }

            @Override
            public java.net.URL getResource(String name) {
                if (name.startsWith("org/springframework/jdbc/")) {
                    return null;
                }
                return super.getResource(name);
            }
        };
        ClassLoader withoutJdbcOrSetting = new ClassLoader(getClass().getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.startsWith("org.springframework.jdbc.")
                        || name.startsWith("org.eulerframework.setting.")) {
                    throw new ClassNotFoundException(name);
                }
                return super.loadClass(name, resolve);
            }

            @Override
            public java.net.URL getResource(String name) {
                if (name.startsWith("org/springframework/jdbc/")
                        || name.startsWith("org/eulerframework/setting/")) {
                    return null;
                }
                return super.getResource(name);
            }
        };
        try (AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext()) {
            ctx.setServletContext(stubServletContext());
            ctx.setClassLoader(withoutJdbcOrSetting);
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.dev.kid", "crypto-only-k1",
                    "euler.security.crypto.jwk.keys.dev.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.dev.properties.passphrase", "crypto-only-secret",
                    "euler.security.crypto.encryption.enabled", "true",
                    "euler.security.crypto.encryption.kid", "crypto-only-k1",
                    "euler.security.web.endpoint.crypto.enabled", "true"
            )));
            ctx.register(EulerSecurityCryptoAutoConfiguration.class,
                    EulerSecurityCryptoWebAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBean(JwkRepository.class) instanceof InMemoryJwkRepository);
            assertTrue(ctx.getBean(DataEncryptionPolicySource.class) instanceof InMemoryDataEncryptionPolicySource);
            assertNotNull(ctx.getBean(DataEncryptionManagementEndpoint.class));
            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String ct = cipher.encrypt("pure-crypto-only");
            assertEquals("crypto-only-k1", JWEObject.parse(ct).getHeader().getKeyID());
            assertEquals("pure-crypto-only", cipher.decrypt(ct));
        }

        // Pure InMemoryJwkRepository + SettingStore (without spring-jdbc or SettingService bean)
        // activates SettingStoreDataEncryptionPolicySource + DataEncryptionManagementEndpoint
        try (AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext()) {
            ctx.setServletContext(stubServletContext());
            ctx.setClassLoader(withoutJdbc);
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.dev.kid", "inmem-policy-k1",
                    "euler.security.crypto.jwk.keys.dev.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.dev.properties.passphrase", "inmem-policy-secret",
                    "euler.security.crypto.encryption.enabled", "true",
                    "euler.security.crypto.encryption.kid", "inmem-policy-k1",
                    "euler.security.web.endpoint.crypto.enabled", "true"
            )));
            ctx.register(CustomSettingStoreConfig.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerSecurityCryptoWebAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBean(JwkRepository.class) instanceof InMemoryJwkRepository);
            assertTrue(ctx.getBeansOfType(JwkManageService.class).isEmpty());
            assertTrue(ctx.getBeansOfType(SettingService.class).isEmpty());
            DataEncryptionPolicySource policySource = ctx.getBean(DataEncryptionPolicySource.class);
            assertTrue(policySource instanceof SettingStoreDataEncryptionPolicySource);
            assertEquals("inmem-policy-k1", policySource.loadPolicy().kid());
            assertNotNull(ctx.getBean(DataEncryptionManagementEndpoint.class));
            assertNotNull(ctx.getBean("dataEncryptionManagementRouterFunction", RouterFunction.class));
            assertFalse(ctx.containsBean("jwkManagementEndpoint"));
            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String ct = cipher.encrypt("inmem-closed-loop");
            assertEquals("inmem-policy-k1", JWEObject.parse(ct).getHeader().getKeyID());
            assertEquals("inmem-closed-loop", cipher.decrypt(ct));
        }

        // Custom JwkManageService bean (custom KMS without spring-jdbc on classpath) bridges via ManagedJwkRepository,
        // activates SettingStoreDataEncryptionPolicySource + DataEncryptionManagementEndpoint, while skipping KMS endpoint
        try (AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext()) {
            ctx.setServletContext(stubServletContext());
            ctx.setClassLoader(withoutJdbc);
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.dev.kid", "custom-kms-k1",
                    "euler.security.crypto.jwk.keys.dev.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.dev.properties.passphrase", "custom-kms-secret",
                    "euler.security.crypto.encryption.enabled", "true",
                    "euler.security.crypto.encryption.kid", "custom-kms-k1",
                    "euler.security.web.endpoint.crypto.enabled", "true"
            )));
            ctx.register(CustomKeyManageServiceConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerSecurityCryptoWebAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBean(JwkRepository.class) instanceof ManagedJwkRepository);
            assertTrue(ctx.getBean(DataEncryptionPolicySource.class) instanceof SettingStoreDataEncryptionPolicySource);
            assertNotNull(ctx.getBean(DataEncryptionManagementEndpoint.class));
            assertNotNull(ctx.getBean("dataEncryptionManagementRouterFunction", RouterFunction.class));
            assertFalse(ctx.containsBean("jwkManagementEndpoint"));
            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String ct = cipher.encrypt("custom-kms-without-builtin-kms");
            assertEquals("custom-kms-k1", JWEObject.parse(ct).getHeader().getKeyID());
            assertEquals("custom-kms-without-builtin-kms", cipher.decrypt(ct));
        }
    }

    @Test(expected = Exception.class)
    public void rejectsDuplicateKidAcrossAlgorithmsInConfiguredKeys() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.aes256.kid", "dup-kid",
                    "euler.security.crypto.jwk.keys.aes256.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.aes256.properties.passphrase", "aes-secret",
                    "euler.security.crypto.jwk.keys.aes128.kid", "dup-kid",
                    "euler.security.crypto.jwk.keys.aes128.alg", "A128GCM",
                    "euler.security.crypto.jwk.keys.aes128.properties.passphrase", "other-secret"
            )));
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();
        }
    }

    @Test
    public void wiresMultiKekProtectorAndJdbcSettingBackedEncryptionManagementAutomaticallyWhenMasterKeysAndJdbcArePresent() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.old.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.old.properties.passphrase", "old-kek-secret",
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v2",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "new-kek-secret"
            )));
            ctx.register(MockJdbcInfraConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBean(SettingStore.class) instanceof JdbcSettingStore);
            assertNotNull(ctx.getBean(SettingService.class));
            JwkProtector protector = ctx.getBean(JwkProtector.class);
            assertTrue(ctx.getBean(JwkManageService.class) instanceof JdbcJwkManageService);
            assertTrue(ctx.getBean(JwkRepository.class) instanceof ManagedJwkRepository);
            assertTrue(ctx.getBean(DataEncryptionPolicySource.class) instanceof SettingStoreDataEncryptionPolicySource);
            String wrapped = protector.wrap(new JwkEntry(EncryptionMethod.A256GCM.getName(), "dek-1", new byte[32]).jwk());
            assertEquals("master-v2", JWEObject.parse(wrapped).getHeader().getKeyID());
            assertFalse(protector.needsRewrap(wrapped));
        }
    }

    @Test
    public void wiresJwkProtectorWhenMasterKeysAreConfiguredEvenWithoutJdbcStorage() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-standalone",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "standalone-kek-secret"
            )));
            ctx.register(EulerSecurityJwkVaultAutoConfiguration.class, EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            JwkProtector protector = ctx.getBean(JwkProtector.class);
            String wrapped = protector.wrap(new JwkEntry(EncryptionMethod.A256GCM.getName(), "dek-1", new byte[32]).jwk());
            assertEquals("master-standalone", JWEObject.parse(wrapped).getHeader().getKeyID());
            assertTrue(ctx.getBeansOfType(JwkManageService.class).isEmpty());
        }
    }

    @Test
    public void customUserSettingStoreActivatesSettingServiceAndDataEncryptionManagementWithoutJdbc() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.dev.kid", "custom-store-k1",
                    "euler.security.crypto.jwk.keys.dev.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.dev.properties.passphrase", "custom-secret",
                    "euler.security.crypto.encryption.enabled", "true",
                    "euler.security.crypto.encryption.kid", "custom-store-k1"
            )));
            ctx.register(
                    CustomSettingStoreConfig.class,
                    CustomKeyManageServiceConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBean(SettingStore.class) instanceof InMemorySettingStore);
            assertNotNull(ctx.getBean(SettingService.class));
            DataEncryptionPolicySource policySource = ctx.getBean(DataEncryptionPolicySource.class);
            assertTrue(policySource instanceof SettingStoreDataEncryptionPolicySource);
            assertTrue(policySource.loadPolicy().enabled());
            assertEquals("custom-store-k1", policySource.loadPolicy().kid());

            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String ct = cipher.encrypt("extensible-store-payload");
            assertEquals("custom-store-k1", JWEObject.parse(ct).getHeader().getKeyID());
            assertEquals("extensible-store-payload", cipher.decrypt(ct));
        }
    }

    @Test
    public void settingAutoConfigurationFallsBackToInMemoryStoreWhenJdbcAbsent() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.register(EulerSettingAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBean(SettingStore.class) instanceof InMemorySettingStore);
            SettingService settingService = ctx.getBean(SettingService.class);
            assertNotNull(settingService);
            settingService.put("demo", "flag", true);
            assertEquals(Boolean.TRUE, settingService.getOrDefault("demo", "flag", Boolean.class, false));
        }
    }

    @Test
    public void oauth2CustomJwkBeansNeverHijackCryptoDomain() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.keys.dev.kid", "crypto-local-k1",
                    "euler.security.crypto.jwk.keys.dev.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.dev.properties.passphrase", "crypto-local-secret",
                    "euler.security.crypto.encryption.enabled", "true",
                    "euler.security.crypto.encryption.kid", "crypto-local-k1"
            )));
            ctx.register(OAuth2OnlyCustomBeansConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            JwkRepository cryptoRepo = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME,
                    JwkRepository.class);
            assertTrue(cryptoRepo instanceof InMemoryJwkRepository);
            assertTrue(ctx.getBeansOfType(JwkManagementEndpoint.class).isEmpty());

            // Policy source & web endpoint must bind strictly to cryptoJwkRepository, never oauth2JwkRepository
            DataEncryptionPolicySource policySource = ctx.getBean(DataEncryptionPolicySource.class);
            assertTrue(policySource instanceof SettingStoreDataEncryptionPolicySource);
            assertEquals("crypto-local-k1", policySource.loadPolicy().kid());
            assertEquals(List.of("crypto-local-k1"),
                    cryptoRepo.loadMetadata().stream().map(JwkMetadata::getKid).toList());

            TextEncryptor cipher = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_TEXT_ENCRYPTOR_BEAN_NAME,
                    TextEncryptor.class);
            String ct = cipher.encrypt("isolated-from-oauth2");
            assertEquals("crypto-local-k1", JWEObject.parse(ct).getHeader().getKeyID());
            assertEquals("isolated-from-oauth2", cipher.decrypt(ct));
        }
    }

    @Test
    public void cryptoSeedModeSupportsUpsertOverride() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.jwk.seed-mode", "upsert",
                    "euler.security.crypto.jwk.keys.dev.kid", "seeded-k1",
                    "euler.security.crypto.jwk.keys.dev.alg", EncryptionMethod.A256GCM.getName(),
                    "euler.security.crypto.jwk.keys.dev.status", "ACTIVE",
                    "euler.security.crypto.jwk.keys.dev.properties.passphrase", "dev-secret"
            )));
            ctx.register(PrePopulatedCryptoManageServiceConfig.class, EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            JwkRepository cryptoRepo = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME,
                    JwkRepository.class);
            assertEquals(JwkStatus.ACTIVE, cryptoRepo.getJwk("seeded-k1").status());
        }
    }

    @Test
    public void avoidsCircularDependencyWhenEntityManagerFactoryInstantiatesAttributeConverterEarly() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "kek-secret"
            )));
            ctx.register(JpaConverterCycleSimulationConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            assertNotNull(ctx.getBean(SimulatedEntityManagerFactory.class));
            assertTrue(ctx.getBean(SettingStore.class) instanceof JdbcSettingStore);
            assertTrue(ctx.getBean(JwkManageService.class) instanceof JdbcJwkManageService);
            assertTrue(ctx.getBean(JwkRepository.class) instanceof ManagedJwkRepository);
            assertTrue(ctx.getBean(DataEncryptionPolicySource.class) instanceof SettingStoreDataEncryptionPolicySource);
            assertTrue(ctx.getBeansOfType(EulerAuthorizeHttpRequestsCustomizer.class).isEmpty());
        }
    }

    @Test
    public void exposesCryptoAndJwkEndpointsIndependentlyInJdbcWebApplication() {
        try (AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext()) {
            ctx.setServletContext(stubServletContext());
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "kek-secret",
                    "euler.security.web.endpoint.crypto.enabled", "true",
                    "euler.security.web.endpoint.jwk.enabled", "true"
            )));
            ctx.register(
                    MockJdbcInfraConfig.class,
                    TestWebSecurityConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerSecurityCryptoWebAutoConfiguration.class,
                    EulerSecurityJwkWebAutoConfiguration.class);
            ctx.refresh();

            assertNotNull(ctx.getBean(DataEncryptionManagementEndpoint.class));
            assertNotNull(ctx.getBean("dataEncryptionManagementRouterFunction", RouterFunction.class));
            assertNotNull(ctx.getBean("jwkManagementEndpoint", JwkManagementEndpoint.class));
            assertNotNull(ctx.getBean("jwkManagementRouterFunction", RouterFunction.class));
            EulerSecurityCryptoEndpointProperties cryptoEndpointProps =
                    ctx.getBean(EulerSecurityCryptoEndpointProperties.class);
            assertEquals("/crypto", cryptoEndpointProps.getBasePath());
            assertEquals(List.of("root", "admin"), cryptoEndpointProps.getAuthorities());
            EulerSecurityJwkEndpointProperties jwkEndpointProps =
                    ctx.getBean(EulerSecurityJwkEndpointProperties.class);
            assertEquals("/jwks", jwkEndpointProps.getBasePath());
            assertEquals(List.of("root", "admin"), jwkEndpointProps.getAuthorities());
        }

        // Enabling only crypto endpoint does NOT activate JWK endpoint
        try (AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext()) {
            ctx.setServletContext(stubServletContext());
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "kek-secret",
                    "euler.security.web.endpoint.crypto.enabled", "true"
            )));
            ctx.register(
                    MockJdbcInfraConfig.class,
                    TestWebSecurityConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerSecurityCryptoWebAutoConfiguration.class,
                    EulerSecurityJwkWebAutoConfiguration.class);
            ctx.refresh();

            assertNotNull(ctx.getBean(DataEncryptionManagementEndpoint.class));
            assertTrue(ctx.getBeansOfType(JwkManagementEndpoint.class).isEmpty());
        }
    }

    @Test
    public void allowsAdditionalJwkManagementEndpointBeansToCoexistWithAutoConfiguredEndpoint() {
        try (AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext()) {
            ctx.setServletContext(stubServletContext());
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "kek-secret",
                    "euler.security.web.endpoint.jwk.enabled", "true"
            )));
            ctx.register(
                    MockJdbcInfraConfig.class,
                    AdditionalJwkEndpointConfig.class,
                    TestWebSecurityConfig.class,
                    EulerSettingAutoConfiguration.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerSecurityJwkWebAutoConfiguration.class);
            ctx.refresh();

            assertEquals(2, ctx.getBeansOfType(JwkManagementEndpoint.class).size());
            assertNotNull(ctx.getBean("jwkManagementEndpoint", JwkManagementEndpoint.class));
            assertNotNull(ctx.getBean("oauth2JwkManagementEndpoint", JwkManagementEndpoint.class));
            assertNotNull(ctx.getBean("jwkManagementRouterFunction", RouterFunction.class));
        }
    }

    @Test
    public void enforcesDefaultRootAndAdminAuthoritiesIndependentlyAcrossCryptoAndJwkNamespaces() throws Exception {
        try (AnnotationConfigWebApplicationContext ctx = createWebContext(Map.of(
                "euler.security.web.endpoint.crypto.enabled", "true",
                "euler.security.web.endpoint.jwk.enabled", "true"
        ))) {
            AuthorizationFilter authzFilter = extractAuthorizationFilter(ctx.getBean(SecurityFilterChain.class));

            // Anonymous -> denied across both /crypto/** and /jwks/**
            assertAccessDenied(authzFilter, anonymousPrincipal(), "GET", "/crypto");
            assertAccessDenied(authzFilter, anonymousPrincipal(), "GET", "/crypto/encryption-policy");
            assertAccessDenied(authzFilter, anonymousPrincipal(), "GET", "/jwks");
            assertAccessDenied(authzFilter, anonymousPrincipal(), "GET", "/jwks/k1");

            // Authenticated ordinary 'user' -> denied across both namespaces, allowed elsewhere
            Authentication regularUser = authenticatedPrincipal("user");
            assertAccessDenied(authzFilter, regularUser, "GET", "/crypto");
            assertAccessDenied(authzFilter, regularUser, "PUT", "/crypto/encryption-policy");
            assertAccessDenied(authzFilter, regularUser, "GET", "/crypto/encryption-algorithms");
            assertAccessDenied(authzFilter, regularUser, "GET", "/crypto/encryption-keys");
            assertAccessDenied(authzFilter, regularUser, "GET", "/jwks");
            assertAccessDenied(authzFilter, regularUser, "POST", "/jwks");
            assertAccessDenied(authzFilter, regularUser, "GET", "/jwks/k1");
            assertAccessDenied(authzFilter, regularUser, "PATCH", "/jwks/k1");
            assertAccessGranted(authzFilter, regularUser, "GET", "/profile");

            // 'admin' and 'root' -> granted across both namespaces
            Authentication adminUser = authenticatedPrincipal("admin");
            assertAccessGranted(authzFilter, adminUser, "GET", "/crypto");
            assertAccessGranted(authzFilter, adminUser, "PUT", "/crypto/encryption-policy");
            assertAccessGranted(authzFilter, adminUser, "GET", "/crypto/encryption-algorithms");
            assertAccessGranted(authzFilter, adminUser, "GET", "/crypto/encryption-keys");
            assertAccessGranted(authzFilter, adminUser, "GET", "/jwks");
            assertAccessGranted(authzFilter, adminUser, "POST", "/jwks");
            assertAccessGranted(authzFilter, adminUser, "GET", "/jwks/k1");
            assertAccessGranted(authzFilter, adminUser, "PATCH", "/jwks/k1");

            Authentication rootUser = authenticatedPrincipal("root");
            assertAccessGranted(authzFilter, rootUser, "PATCH", "/crypto/encryption-policy");
            assertAccessGranted(authzFilter, rootUser, "DELETE", "/jwks/k1");
        }
    }

    @Test
    public void supportsIndependentCustomBasePathsAndAuthoritiesForCryptoAndJwkWhileRejectingTrailingSlash() throws Exception {
        try (AnnotationConfigWebApplicationContext ctx = createWebContext(Map.of(
                "euler.security.web.endpoint.crypto.enabled", "true",
                "euler.security.web.endpoint.crypto.base-path", "internal/crypto",
                "euler.security.web.endpoint.crypto.authorities[0]", "crypto_ops",
                "euler.security.web.endpoint.jwk.enabled", "true",
                "euler.security.web.endpoint.jwk.base-path", "internal/jwks",
                "euler.security.web.endpoint.jwk.authorities[0]", "jwk_ops"
        ))) {
            AuthorizationFilter authzFilter = extractAuthorizationFilter(ctx.getBean(SecurityFilterChain.class));

            Authentication adminUser = authenticatedPrincipal("admin");
            assertAccessDenied(authzFilter, adminUser, "PUT", "/internal/crypto/encryption-policy");
            assertAccessDenied(authzFilter, adminUser, "GET", "/internal/jwks");

            Authentication cryptoOpsUser = authenticatedPrincipal("crypto_ops");
            assertAccessGranted(authzFilter, cryptoOpsUser, "PUT", "/internal/crypto/encryption-policy");
            assertAccessDenied(authzFilter, cryptoOpsUser, "GET", "/internal/jwks");

            Authentication jwkOpsUser = authenticatedPrincipal("jwk_ops");
            assertAccessDenied(authzFilter, jwkOpsUser, "PUT", "/internal/crypto/encryption-policy");
            assertAccessGranted(authzFilter, jwkOpsUser, "GET", "/internal/jwks");
            assertAccessGranted(authzFilter, jwkOpsUser, "POST", "/internal/jwks");
            assertAccessGranted(authzFilter, jwkOpsUser, "GET", "/internal/jwks/k1");
        }

        try {
            createWebContext(Map.of(
                    "euler.security.web.endpoint.crypto.enabled", "true",
                    "euler.security.web.endpoint.crypto.base-path", "/internal/crypto/"
            )).close();
            fail("Expected trailing slash in crypto base-path to fail fast");
        }
        catch (Exception expected) {
            assertTrue(expected.getMessage().contains("must not end with '/'")
                    || (expected.getCause() != null && expected.getCause().getMessage().contains("must not end with '/'")));
        }

        try {
            createWebContext(Map.of(
                    "euler.security.web.endpoint.jwk.enabled", "true",
                    "euler.security.web.endpoint.jwk.base-path", "/internal/jwks/"
            )).close();
            fail("Expected trailing slash in jwk base-path to fail fast");
        }
        catch (Exception expected) {
            assertTrue(expected.getMessage().contains("must not end with '/'")
                    || (expected.getCause() != null && expected.getCause().getMessage().contains("must not end with '/'")));
        }
    }

    private static AnnotationConfigWebApplicationContext createWebContext(Map<String, Object> properties) {
        AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext();
        ctx.setServletContext(stubServletContext());
        ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", properties));
        ctx.register(TestWebSecurityConfig.class,
                EulerSecurityCryptoAutoConfiguration.class,
                EulerSecurityCryptoWebAutoConfiguration.class,
                EulerSecurityJwkWebAutoConfiguration.class);
        ctx.refresh();
        return ctx;
    }

    private static AuthorizationFilter extractAuthorizationFilter(SecurityFilterChain chain) {
        for (Filter filter : chain.getFilters()) {
            if (filter instanceof AuthorizationFilter authorizationFilter) {
                return authorizationFilter;
            }
        }
        throw new IllegalStateException("AuthorizationFilter not found in SecurityFilterChain");
    }

    private static Authentication authenticatedPrincipal(String... authorities) {
        return UsernamePasswordAuthenticationToken.authenticated(
                "principal", null, AuthorityUtils.createAuthorityList(authorities));
    }

    private static Authentication anonymousPrincipal() {
        return new AnonymousAuthenticationToken(
                "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
    }

    private static void assertAccessGranted(AuthorizationFilter filter,
                                            Authentication auth,
                                            String method,
                                            String path) throws Exception {
        SecurityContextHolder.getContext().setAuthentication(auth);
        try {
            AtomicBoolean proceeded = new AtomicBoolean(false);
            FilterChain chain = (req, res) -> proceeded.set(true);
            filter.doFilter(stubRequest(method, path), stubResponse(), chain);
            assertTrue("Expected access granted for " + method + " " + path, proceeded.get());
        }
        finally {
            SecurityContextHolder.clearContext();
        }
    }

    private static void assertAccessDenied(AuthorizationFilter filter,
                                           Authentication auth,
                                           String method,
                                           String path) throws Exception {
        SecurityContextHolder.getContext().setAuthentication(auth);
        try {
            FilterChain chain = (req, res) -> {
            };
            filter.doFilter(stubRequest(method, path), stubResponse(), chain);
            fail("Expected AccessDeniedException for " + method + " " + path);
        }
        catch (AccessDeniedException expected) {
            // expected
        }
        finally {
            SecurityContextHolder.clearContext();
        }
    }

    private static ServletContext stubServletContext() {
        return (ServletContext) Proxy.newProxyInstance(
                EulerSecurityCryptoAutoConfigurationTests.class.getClassLoader(),
                new Class<?>[]{ServletContext.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getContextPath" -> "";
                    case "getAttributeNames", "getInitParameterNames" -> Collections.emptyEnumeration();
                    case "getAttribute", "getInitParameter" -> null;
                    case "getMajorVersion" -> 6;
                    case "getMinorVersion" -> 0;
                    default -> null;
                });
    }

    private static HttpServletRequest stubRequest(String httpMethod, String path) {
        Map<String, Object> attributes = new HashMap<>();
        HttpServletMapping mapping = (HttpServletMapping) Proxy.newProxyInstance(
                EulerSecurityCryptoAutoConfigurationTests.class.getClassLoader(),
                new Class<?>[]{HttpServletMapping.class},
                (p, m, a) -> switch (m.getName()) {
                    case "getMappingMatch" -> MappingMatch.PATH;
                    case "getMatchValue", "getPattern", "getServletName" -> "";
                    default -> null;
                });
        return (HttpServletRequest) Proxy.newProxyInstance(
                EulerSecurityCryptoAutoConfigurationTests.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getMethod" -> httpMethod;
                    case "getContextPath" -> "";
                    case "getServletPath", "getRequestURI" -> path;
                    case "getPathInfo", "getQueryString" -> null;
                    case "getHttpServletMapping" -> mapping;
                    case "getAttribute" -> attributes.get((String) args[0]);
                    case "setAttribute" -> {
                        attributes.put((String) args[0], args[1]);
                        yield null;
                    }
                    case "removeAttribute" -> {
                        attributes.remove((String) args[0]);
                        yield null;
                    }
                    default -> null;
                });
    }

    private static HttpServletResponse stubResponse() {
        return (HttpServletResponse) Proxy.newProxyInstance(
                EulerSecurityCryptoAutoConfigurationTests.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class},
                (proxy, method, args) -> null);
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebSecurity
    static class TestWebSecurityConfig {

        @Bean
        public SecurityFilterChain testSecurityFilterChain(
                HttpSecurity http,
                ObjectProvider<EulerAuthorizeHttpRequestsCustomizer> authorizeCustomizers) throws Exception {
            http.authorizeHttpRequests(authorize -> {
                authorizeCustomizers.orderedStream().forEach(c -> c.customize(authorize));
                authorize.anyRequest().authenticated();
            });
            return http.build();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class JpaConverterCycleSimulationConfig {

        @Bean
        public SimulatedEntityManagerFactory entityManagerFactory(BeanFactory beanFactory) {
            SimulatedEncryptedConverter converter = beanFactory.getBean(SimulatedEncryptedConverter.class);
            return new SimulatedEntityManagerFactory(converter);
        }

        @Bean
        public SimulatedEncryptedConverter simulatedEncryptedConverter(TextEncryptor textEncryptor) {
            return new SimulatedEncryptedConverter(textEncryptor);
        }

        @Bean
        public SimulatedJpaTransactionManager transactionManager(SimulatedEntityManagerFactory emf) {
            return new SimulatedJpaTransactionManager(emf);
        }

        @Bean
        public TransactionOperations transactionTemplate(SimulatedJpaTransactionManager txManager) {
            assertNotNull(txManager);
            return TransactionOperations.withoutTransaction();
        }

        @Bean
        public JdbcOperations jdbcOperations() {
            return new JdbcTemplate(new DriverManagerDataSource());
        }
    }

    static class SimulatedEntityManagerFactory {
        final SimulatedEncryptedConverter converter;

        SimulatedEntityManagerFactory(SimulatedEncryptedConverter converter) {
            this.converter = converter;
        }
    }

    static class SimulatedEncryptedConverter {
        final TextEncryptor textEncryptor;

        SimulatedEncryptedConverter(TextEncryptor textEncryptor) {
            this.textEncryptor = textEncryptor;
        }
    }

    static class SimulatedJpaTransactionManager {
        final SimulatedEntityManagerFactory emf;

        SimulatedJpaTransactionManager(SimulatedEntityManagerFactory emf) {
            this.emf = emf;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class MockJdbcInfraConfig {

        @Bean
        public JdbcOperations jdbcOperations() {
            return new JdbcTemplate(new DriverManagerDataSource());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomSettingStoreConfig {

        @Bean
        public SettingStore customSettingStore() {
            return new InMemorySettingStore();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomKeyManageServiceConfig {

        @Bean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
        public JwkManageService cryptoJwkManageService() {
            return new StubJwkManageService();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class AdditionalJwkEndpointConfig {

        @Bean(name = "oauth2JwkManagementEndpoint")
        public JwkManagementEndpoint oauth2JwkManagementEndpoint() {
            return new JwkManagementEndpoint(new StubJwkManageService());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class PrePopulatedCryptoManageServiceConfig {

        @Bean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
        public JwkManageService cryptoJwkManageService() {
            StubJwkManageService stub = new StubJwkManageService();
            stub.saveJwk(new JwkEntry(EncryptionMethod.A256GCM.getName(), "seeded-k1", new byte[32], JwkStatus.DEPRECATED));
            return stub;
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class OAuth2OnlyCustomBeansConfig {

        @Bean(name = EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME)
        public JwkManageService oauth2JwkManageService() {
            return new StubJwkManageService();
        }

        @Bean(name = EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_REPOSITORY_BEAN_NAME)
        public JwkRepository oauth2JwkRepository() {
            return InMemoryJwkRepository.builder()
                    .addKey(EncryptionMethod.A256GCM.getName(), "oauth2-hijack-k1", new byte[32], JwkStatus.ACTIVE)
                    .build();
        }
    }

    static class StubJwkManageService implements JwkManageService {

        private final List<JwkEntry> store = new ArrayList<>();

        @Override
        public JwkMetadata saveJwk(JwkEntry entry) {
            this.store.add(entry);
            return DefaultJwkMetadata.from(entry);
        }

        @Override
        public JwkMetadata loadJwkByKid(String kid) {
            return this.store.stream()
                    .filter(e -> e.kid().equals(kid))
                    .findFirst()
                    .map(DefaultJwkMetadata::from)
                    .orElse(null);
        }

        @Override
        public List<JwkMetadata> listJwks(String alg) {
            return this.store.stream()
                    .filter(e -> alg == null || e.alg().equalsIgnoreCase(alg))
                    .<JwkMetadata>map(DefaultJwkMetadata::from)
                    .toList();
        }

        @Override
        public JWK loadPublicJwkByKid(String kid) {
            return this.store.stream()
                    .filter(e -> e.kid().equals(kid) && e.status() != JwkStatus.RETIRED)
                    .findFirst()
                    .map(e -> e.jwk().toPublicJWK())
                    .orElse(null);
        }

        @Override
        public List<JWK> listPublicJwks() {
            return this.store.stream()
                    .filter(e -> e.status() != JwkStatus.RETIRED)
                    .map(e -> e.jwk().toPublicJWK())
                    .filter(java.util.Objects::nonNull)
                    .toList();
        }

        @Override
        public JwkEntry loadJwkEntryByKid(String kid) {
            return this.store.stream()
                    .filter(e -> e.kid().equals(kid))
                    .findFirst()
                    .orElse(null);
        }

        @Override
        public List<JwkEntry> listJwkEntriesByStatus(JwkStatus status) {
            return this.store.stream()
                    .filter(e -> e.status() == status)
                    .toList();
        }

        @Override
        public List<JwkEntry> listJwkEntries() {
            return List.copyOf(this.store);
        }

        @Override
        public void updateJwk(JwkMetadata jwk) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void updateJwk(JwkEntry entry) {
            this.store.removeIf(e -> e.kid().equals(entry.kid()));
            this.store.add(entry);
        }

        @Override
        public void patchJwk(JwkMetadata jwk) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void deleteJwk(String kid) {
            throw new UnsupportedOperationException();
        }

        @Override
        public String getFingerprint() {
            return JwkEntry.hashFingerprints(this.store);
        }

        @Override
        public int rewrapJwks() {
            throw new UnsupportedOperationException();
        }
    }
}
