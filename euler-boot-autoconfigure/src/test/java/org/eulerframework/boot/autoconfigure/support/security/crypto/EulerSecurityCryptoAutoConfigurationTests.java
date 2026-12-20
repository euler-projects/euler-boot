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

import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.PlainObject;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletMapping;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.MappingMatch;
import org.eulerframework.boot.autoconfigure.support.security.EulerAuthorizeHttpRequestsCustomizer;
import org.eulerframework.security.crypto.CryptoKey;
import org.eulerframework.security.crypto.DataCipher;
import org.eulerframework.security.crypto.DefaultCryptoKey;
import org.eulerframework.security.crypto.InMemoryKeyRepository;
import org.eulerframework.security.crypto.JweDataCipher;
import org.eulerframework.security.crypto.KeyEntry;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyProtector;
import org.eulerframework.security.crypto.KeyRepository;
import org.eulerframework.security.crypto.KeyStatus;
import org.eulerframework.security.crypto.ManagedKeyRepository;
import org.eulerframework.security.crypto.PlainDataCipher;
import org.eulerframework.security.crypto.jdbc.JdbcKeyManageService;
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
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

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
    public void defaultsToPlaintextModeWithoutKeyManageServiceWhenUnconfigured() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBeansOfType(KeyManageService.class).isEmpty());
            assertTrue(ctx.getBean(KeyRepository.class) instanceof InMemoryKeyRepository);

            DataCipher cipher = ctx.getBean(DataCipher.class);
            String plainJose = cipher.encrypt("default-plaintext");
            assertNotNull(PlainObject.parse(plainJose));
            assertEquals("default-plaintext", cipher.decrypt(plainJose));
        }
    }

    @Test
    public void wiresInMemoryKeyRepositoryWithStandardJweAndMultipleActiveKeys() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.primary-alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.keys.old.kid", "k0",
                    "euler.security.crypto.keys.old.alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.keys.old.properties.passphrase", "old-secret",
                    "euler.security.crypto.keys.current.kid", "k1",
                    "euler.security.crypto.keys.current.alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.keys.current.primary", "true",
                    "euler.security.crypto.keys.current.properties.passphrase", "new-secret"
            )));
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            KeyRepository keyRepository = ctx.getBean(KeyRepository.class);
            assertTrue(keyRepository instanceof InMemoryKeyRepository);
            assertEquals("k1", keyRepository.getPrimaryKey(JweDataCipher.DEFAULT_ALGORITHM).kid());
            assertEquals(KeyStatus.ACTIVE, keyRepository.getKey(JweDataCipher.DEFAULT_ALGORITHM, "k0").status());
            assertFalse(keyRepository.getKey(JweDataCipher.DEFAULT_ALGORITHM, "k0").primary());

            DataCipher cipher = ctx.getBean(DataCipher.class);
            String encrypted = cipher.encrypt("hello-jose-jwe");
            assertEquals("k1", JWEObject.parse(encrypted).getHeader().getKeyID());
            assertEquals("hello-jose-jwe", cipher.decrypt(encrypted));
        }
    }

    @Test
    public void supportsJoseNoneAlgorithmWithoutAnyConfiguredKeys() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.primary-alg", PlainDataCipher.ALGORITHM
            )));
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            DataCipher cipher = ctx.getBean(DataCipher.class);
            String plainJose = cipher.encrypt("dev-plaintext");
            assertNotNull(PlainObject.parse(plainJose));
            assertEquals("dev-plaintext", cipher.decrypt(plainJose));
        }
    }

    @Test
    public void bridgesCustomKeyManageServiceViaManagedKeyRepositoryAndSeedsEntries() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.primary-alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.keys.dev.kid", "seeded-k1",
                    "euler.security.crypto.keys.dev.alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.keys.dev.primary", "true",
                    "euler.security.crypto.keys.dev.properties.passphrase", "dev-secret"
            )));
            ctx.register(CustomKeyManageServiceConfig.class, EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            KeyRepository keyRepository = ctx.getBean(KeyRepository.class);
            assertTrue(keyRepository instanceof ManagedKeyRepository);
            assertEquals("seeded-k1", keyRepository.getPrimaryKey(JweDataCipher.DEFAULT_ALGORITHM).kid());

            DataCipher cipher = ctx.getBean(DataCipher.class);
            assertEquals("bridged", cipher.decrypt(cipher.encrypt("bridged")));
        }
    }

    @Test(expected = Exception.class)
    public void rejectsDuplicateKidAcrossAlgorithmsInConfiguredKeys() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.primary-alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.keys.aes256.kid", "dup-kid",
                    "euler.security.crypto.keys.aes256.alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.keys.aes256.primary", "true",
                    "euler.security.crypto.keys.aes256.properties.passphrase", "aes-secret",
                    "euler.security.crypto.keys.aes128.kid", "dup-kid",
                    "euler.security.crypto.keys.aes128.alg", "A128GCM",
                    "euler.security.crypto.keys.aes128.primary", "true",
                    "euler.security.crypto.keys.aes128.properties.passphrase", "other-secret"
            )));
            ctx.register(EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();
        }
    }

    @Test
    public void wiresMultiKekJweProtectorFromMasterKeysWhenJdbcStorageIsSelected() throws ParseException {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.storage", "jdbc",
                    "euler.security.crypto.primary-alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.master-keys.old.kid", "master-v1",
                    "euler.security.crypto.master-keys.old.properties.passphrase", "old-kek-secret",
                    "euler.security.crypto.master-keys.current.kid", "master-v2",
                    "euler.security.crypto.master-keys.current.primary", "true",
                    "euler.security.crypto.master-keys.current.properties.passphrase", "new-kek-secret"
            )));
            ctx.register(MockJdbcInfraConfig.class, EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            KeyProtector protector = ctx.getBean(KeyProtector.class);
            assertTrue(ctx.getBean(KeyManageService.class) instanceof JdbcKeyManageService);
            assertTrue(ctx.getBean(KeyRepository.class) instanceof ManagedKeyRepository);
            String wrapped = protector.wrap(JweDataCipher.DEFAULT_ALGORITHM, "dek-1", new byte[32]);
            assertEquals("master-v2", JWEObject.parse(wrapped).getHeader().getKeyID());
            assertFalse(protector.needsRewrap(wrapped));
        }
    }

    @Test
    public void avoidsCircularDependencyWhenEntityManagerFactoryInstantiatesAttributeConverterEarly() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.storage", "jdbc",
                    "euler.security.crypto.primary-alg", JweDataCipher.DEFAULT_ALGORITHM,
                    "euler.security.crypto.master-keys.current.kid", "master-v1",
                    "euler.security.crypto.master-keys.current.primary", "true",
                    "euler.security.crypto.master-keys.current.properties.passphrase", "kek-secret"
            )));
            ctx.register(JpaConverterCycleSimulationConfig.class, EulerSecurityCryptoAutoConfiguration.class);
            ctx.refresh();

            assertNotNull(ctx.getBean(SimulatedEntityManagerFactory.class));
            assertTrue(ctx.getBean(KeyManageService.class) instanceof JdbcKeyManageService);
            assertTrue(ctx.getBean(KeyRepository.class) instanceof ManagedKeyRepository);
            assertTrue(ctx.getBeansOfType(EulerAuthorizeHttpRequestsCustomizer.class).isEmpty());
            EulerSecurityCryptoEndpointProperties endpointProps =
                    ctx.getBean(EulerSecurityCryptoEndpointProperties.class);
            assertEquals("/admin/api/crypto", endpointProps.getBasePath());
            assertEquals(List.of("root", "admin"), endpointProps.getAuthorities());
        }
    }

    @Test
    public void enforcesDefaultRootAndAdminAuthoritiesAcrossEntireCryptoAdminNamespace() throws Exception {
        try (AnnotationConfigWebApplicationContext ctx = createWebContext(Map.of(
                "euler.security.web.endpoint.crypto.enabled", "true"
        ))) {
            AuthorizationFilter authzFilter = extractAuthorizationFilter(ctx.getBean(SecurityFilterChain.class));

            // Anonymous -> denied across root, /keys, and future sibling sub-endpoints
            assertAccessDenied(authzFilter, anonymousPrincipal(), "GET", "/admin/api/crypto");
            assertAccessDenied(authzFilter, anonymousPrincipal(), "GET", "/admin/api/crypto/keys");
            assertAccessDenied(authzFilter, anonymousPrincipal(), "GET", "/admin/api/crypto/encryption");

            // Authenticated ordinary 'user' -> denied across entire /admin/api/crypto/** namespace, allowed elsewhere
            Authentication regularUser = authenticatedPrincipal("user");
            assertAccessDenied(authzFilter, regularUser, "GET", "/admin/api/crypto");
            assertAccessDenied(authzFilter, regularUser, "GET", "/admin/api/crypto/keys");
            assertAccessDenied(authzFilter, regularUser, "PATCH", "/admin/api/crypto/keys/k1");
            assertAccessDenied(authzFilter, regularUser, "POST", "/admin/api/crypto/keys/rewrap");
            assertAccessDenied(authzFilter, regularUser, "PUT", "/admin/api/crypto/encryption");
            assertAccessGranted(authzFilter, regularUser, "GET", "/profile");

            // 'admin' and 'root' -> granted across entire /admin/api/crypto/** namespace
            Authentication adminUser = authenticatedPrincipal("admin");
            assertAccessGranted(authzFilter, adminUser, "GET", "/admin/api/crypto");
            assertAccessGranted(authzFilter, adminUser, "GET", "/admin/api/crypto/keys");
            assertAccessGranted(authzFilter, adminUser, "PATCH", "/admin/api/crypto/keys/k1");
            assertAccessGranted(authzFilter, adminUser, "POST", "/admin/api/crypto/keys/rewrap");
            assertAccessGranted(authzFilter, adminUser, "PUT", "/admin/api/crypto/encryption");

            Authentication rootUser = authenticatedPrincipal("root");
            assertAccessGranted(authzFilter, rootUser, "DELETE", "/admin/api/crypto/keys/k1");
            assertAccessGranted(authzFilter, rootUser, "PATCH", "/admin/api/crypto/encryption");
        }
    }

    @Test
    public void supportsCustomEndpointBasePathAndCustomAuthoritiesWhileRejectingTrailingSlash() throws Exception {
        try (AnnotationConfigWebApplicationContext ctx = createWebContext(Map.of(
                "euler.security.web.endpoint.crypto.enabled", "true",
                "euler.security.web.endpoint.crypto.base-path", "internal/crypto",
                "euler.security.web.endpoint.crypto.authorities[0]", "crypto_ops"
        ))) {
            AuthorizationFilter authzFilter = extractAuthorizationFilter(ctx.getBean(SecurityFilterChain.class));

            Authentication adminUser = authenticatedPrincipal("admin");
            assertAccessDenied(authzFilter, adminUser, "GET", "/internal/crypto/keys");
            assertAccessDenied(authzFilter, adminUser, "PUT", "/internal/crypto/encryption");

            Authentication cryptoOpsUser = authenticatedPrincipal("crypto_ops");
            assertAccessGranted(authzFilter, cryptoOpsUser, "GET", "/internal/crypto/keys");
            assertAccessGranted(authzFilter, cryptoOpsUser, "POST", "/internal/crypto/keys/rewrap");
            assertAccessGranted(authzFilter, cryptoOpsUser, "PUT", "/internal/crypto/encryption");
        }

        try {
            createWebContext(Map.of(
                    "euler.security.web.endpoint.crypto.enabled", "true",
                    "euler.security.web.endpoint.crypto.base-path", "/internal/crypto/"
            )).close();
            fail("Expected trailing slash in base-path to fail fast");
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
        ctx.register(TestWebSecurityConfig.class, EulerSecurityCryptoAutoConfiguration.class);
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
            // Mirrors Hibernate's SpringBeanContainer instantiating @Converter beans inside EMF creation
            SimulatedEncryptedConverter converter = beanFactory.getBean(SimulatedEncryptedConverter.class);
            return new SimulatedEntityManagerFactory(converter);
        }

        @Bean
        public SimulatedEncryptedConverter simulatedEncryptedConverter(DataCipher dataCipher) {
            return new SimulatedEncryptedConverter(dataCipher);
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
        final DataCipher dataCipher;

        SimulatedEncryptedConverter(DataCipher dataCipher) {
            this.dataCipher = dataCipher;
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

        @Bean
        public TransactionOperations transactionOperations() {
            return TransactionOperations.withoutTransaction();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomKeyManageServiceConfig {

        @Bean
        public KeyManageService customKeyManageService() {
            return new StubKeyManageService();
        }
    }

    static class StubKeyManageService implements KeyManageService {

        private final List<KeyEntry> store = new ArrayList<>();

        @Override
        public CryptoKey createKey(KeyEntry entry) {
            this.store.add(entry);
            return toCryptoKey(entry);
        }

        @Override
        public CryptoKey generateKey(String alg, String kid, boolean primary) {
            throw new UnsupportedOperationException();
        }

        @Override
        public CryptoKey loadKeyByKid(String kid) {
            return this.store.stream()
                    .filter(e -> e.kid().equals(kid))
                    .findFirst()
                    .map(StubKeyManageService::toCryptoKey)
                    .orElse(null);
        }

        @Override
        public List<CryptoKey> listKeys(String alg) {
            return this.store.stream()
                    .filter(e -> alg == null || e.alg().equalsIgnoreCase(alg))
                    .<CryptoKey>map(StubKeyManageService::toCryptoKey)
                    .toList();
        }

        @Override
        public KeyEntry loadKeyEntryByKid(String kid) {
            return this.store.stream()
                    .filter(e -> e.kid().equals(kid))
                    .findFirst()
                    .orElse(null);
        }

        @Override
        public KeyEntry loadPrimaryKeyEntry(String alg) {
            return this.store.stream()
                    .filter(e -> e.alg().equalsIgnoreCase(alg) && e.primary())
                    .findFirst()
                    .orElse(null);
        }

        @Override
        public void updateKey(CryptoKey key) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void patchKey(CryptoKey key) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void deleteKey(String kid) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int rewrapKeys() {
            throw new UnsupportedOperationException();
        }

        private static DefaultCryptoKey toCryptoKey(KeyEntry entry) {
            DefaultCryptoKey dto = new DefaultCryptoKey();
            dto.reloadKeyEntry(entry);
            return dto;
        }
    }
}
