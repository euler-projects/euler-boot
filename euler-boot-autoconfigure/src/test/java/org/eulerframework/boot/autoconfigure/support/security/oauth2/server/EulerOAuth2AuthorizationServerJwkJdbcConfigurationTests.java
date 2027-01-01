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
package org.eulerframework.boot.autoconfigure.support.security.oauth2.server;

import org.eulerframework.boot.autoconfigure.support.security.crypto.EulerSecurityCryptoAutoConfiguration;
import org.eulerframework.boot.autoconfigure.support.security.jwk.vault.EulerSecurityJwkVaultAutoConfiguration;
import org.eulerframework.security.jwk.InMemoryJwkRepository;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.JwkRepository;
import org.eulerframework.security.jwk.ManagedJwkRepository;
import org.eulerframework.security.jwk.source.RepositoryJwkSource;
import org.eulerframework.security.jwk.vault.JdbcJwkManageService;
import org.junit.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertTrue;

public class EulerOAuth2AuthorizationServerJwkJdbcConfigurationTests {

    @Test
    public void doesNotWireJwkManageServiceOrRepositoryJwkSourceWhenUnconfigured() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBeansOfType(JwkManageService.class).isEmpty());
            assertTrue(ctx.getBeansOfType(RepositoryJwkSource.class).isEmpty());
        }
    }

    @Test
    public void wiresJdbcJwkManageServiceAndRepositoryJwkSourceWithoutCryptoAutoConfigOrLocalKeys() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "kek-secret"
            )));
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkConfiguration.class);
            ctx.refresh();

            JwkManageService manageService = ctx.getBean(
                    EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME,
                    JwkManageService.class);
            assertTrue(manageService instanceof JdbcJwkManageService);

            JwkRepository repository = ctx.getBean(
                    EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_REPOSITORY_BEAN_NAME,
                    JwkRepository.class);
            assertTrue(repository instanceof ManagedJwkRepository);
            assertNotNull(ctx.getBean(RepositoryJwkSource.class));

            EulerAuthorizationServerJwkProperties props = ctx.getBean(EulerAuthorizationServerJwkProperties.class);
            assertEquals(ManagedJwkRepository.SeedMode.INSERT_IF_ABSENT, props.getSeedMode());

            manageService.getFingerprint();
            List<String> sqls = ctx.getBean("recordedSqls", List.class);
            assertTrue(sqls.stream().anyMatch(sql -> sql.contains("FROM oauth2_jwk")));
        }
    }

    @Test
    public void activatesRepositoryJwkSourceWithCustomOauth2JwkRepositoryAndNoLocalKeysOrKms() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.register(CustomOauth2JwkRepositoryConfig.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBeansOfType(JwkManageService.class).isEmpty());
            assertNotNull(ctx.getBean(RepositoryJwkSource.class));
        }
    }

    @Test
    public void isolatesCryptoKeyAndOauth2JwkManageServicesInSameContext() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "kek-secret"
            )));
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkConfiguration.class);
            ctx.refresh();

            JwkManageService cryptoService = ctx.getBean(
                    EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME,
                    JwkManageService.class);
            JwkManageService oauth2Service = ctx.getBean(
                    EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME,
                    JwkManageService.class);

            assertNotSame(cryptoService, oauth2Service);
            assertNotSame(
                    ctx.getBean(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME, JwkRepository.class),
                    ctx.getBean(EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_REPOSITORY_BEAN_NAME, JwkRepository.class));

            List<String> sqls = ctx.getBean("recordedSqls", List.class);
            sqls.clear();
            cryptoService.getFingerprint();
            assertTrue(sqls.stream().anyMatch(sql -> sql.contains("FROM crypto_key")));

            sqls.clear();
            oauth2Service.getFingerprint();
            assertTrue(sqls.stream().anyMatch(sql -> sql.contains("FROM oauth2_jwk")));
        }
    }

    @Test
    public void honorsCustomTableNameAndSeedModeOverrides() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.jwk.vault.master-keys.current.kid", "master-v1",
                    "euler.security.jwk.vault.master-keys.current.primary", "true",
                    "euler.security.jwk.vault.master-keys.current.properties.passphrase", "kek-secret",
                    "euler.security.oauth2.authorizationserver.jwk.jdbc.table-name", "custom_oauth2_jwk",
                    "euler.security.oauth2.authorizationserver.jwk.seed-mode", "upsert"
            )));
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityJwkVaultAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class);
            ctx.refresh();

            EulerAuthorizationServerJwkProperties props = ctx.getBean(EulerAuthorizationServerJwkProperties.class);
            assertEquals(ManagedJwkRepository.SeedMode.UPSERT, props.getSeedMode());

            JwkManageService manageService = ctx.getBean(
                    EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME,
                    JwkManageService.class);
            manageService.getFingerprint();
            List<String> sqls = ctx.getBean("recordedSqls", List.class);
            assertTrue(sqls.stream().anyMatch(sql -> sql.contains("FROM custom_oauth2_jwk")));
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class RecordingJdbcConfig {

        @Bean
        public List<String> recordedSqls() {
            return new ArrayList<>();
        }

        @Bean
        public JdbcOperations jdbcOperations(List<String> recordedSqls) {
            return new JdbcTemplate(new DriverManagerDataSource()) {
                @Override
                public <T> List<T> query(String sql, RowMapper<T> rowMapper) {
                    recordedSqls.add(sql);
                    return List.of();
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomOauth2JwkRepositoryConfig {

        @Bean(name = EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_REPOSITORY_BEAN_NAME)
        public JwkRepository oauth2JwkRepository() {
            return new InMemoryJwkRepository(List.of());
        }
    }
}
