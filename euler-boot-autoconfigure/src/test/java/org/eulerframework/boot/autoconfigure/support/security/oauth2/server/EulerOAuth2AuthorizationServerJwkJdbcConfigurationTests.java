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
import org.eulerframework.security.jwk.JdbcJwkManageService;
import org.eulerframework.security.jwk.JwkManageService;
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

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class EulerOAuth2AuthorizationServerJwkJdbcConfigurationTests {

    @Test
    public void doesNotWireJwkManageServiceByDefault() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class);
            ctx.refresh();

            assertTrue(ctx.getBeansOfType(JwkManageService.class).isEmpty());
        }
    }

    @Test
    public void wiresJdbcJwkManageServiceWithDefaultOauth2JwkTableName() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.master-keys.current.kid", "master-v1",
                    "euler.security.crypto.master-keys.current.primary", "true",
                    "euler.security.crypto.master-keys.current.properties.passphrase", "kek-secret",
                    "euler.security.oauth2.authorizationserver.jwk.storage", "jdbc"
            )));
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class);
            ctx.refresh();

            JwkManageService manageService = ctx.getBean(JwkManageService.class);
            assertTrue(manageService instanceof JdbcJwkManageService);

            manageService.getFingerprint();
            List<String> sqls = ctx.getBean("recordedSqls", List.class);
            assertTrue(sqls.stream().anyMatch(sql -> sql.contains("FROM oauth2_jwk")));
        }
    }

    @Test
    public void honorsCustomTableNameOverride() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.crypto.master-keys.current.kid", "master-v1",
                    "euler.security.crypto.master-keys.current.primary", "true",
                    "euler.security.crypto.master-keys.current.properties.passphrase", "kek-secret",
                    "euler.security.oauth2.authorizationserver.jwk.storage", "jdbc",
                    "euler.security.oauth2.authorizationserver.jwk.jdbc.table-name", "custom_oauth2_jwk"
            )));
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class);
            ctx.refresh();

            JwkManageService manageService = ctx.getBean(JwkManageService.class);
            manageService.getFingerprint();
            List<String> sqls = ctx.getBean("recordedSqls", List.class);
            assertTrue(sqls.stream().anyMatch(sql -> sql.contains("FROM custom_oauth2_jwk")));
        }
    }

    @Test
    public void failsFastWhenJdbcStorageEnabledWithoutKeyProtector() {
        try (AnnotationConfigApplicationContext ctx = new AnnotationConfigApplicationContext()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.security.oauth2.authorizationserver.jwk.storage", "jdbc"
            )));
            ctx.register(RecordingJdbcConfig.class,
                    EulerSecurityCryptoAutoConfiguration.class,
                    EulerOAuth2AuthorizationServerJwkJdbcConfiguration.class);
            ctx.refresh();
            fail("Expected startup failure when KeyProtector is missing");
        }
        catch (Exception ex) {
            Throwable root = ex;
            while (root.getCause() != null) {
                root = root.getCause();
            }
            assertTrue(root.getMessage().contains("KeyProtector"));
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
}
