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
package org.eulerframework.boot.security.oauth2.server.authorization.autoconfigure;

import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.vault.JdbcJwkManageService;
import org.eulerframework.security.jwk.vault.JwkProtector;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;

/**
 * Automatically wires an OAuth2-dedicated {@link JdbcJwkManageService}
 * (defaulting to the {@code oauth2_jwk} table, registered under bean name
 * {@value EulerOAuth2AuthorizationServerJwkConfiguration#OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME}
 * so it remains isolated from the {@code @Primary} {@code cryptoJwkManageService})
 * whenever {@code spring-jdbc} is on the classpath, both
 * {@link JdbcOperations} and {@link JwkProtector} beans exist, and the
 * application has not already supplied its own {@code oauth2JwkManageService}
 * or {@code oauth2JwkRepository} bean.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({JdbcOperations.class, JdbcJwkManageService.class, JwkProtector.class})
@EnableConfigurationProperties(EulerAuthorizationServerJwkProperties.class)
class EulerOAuth2AuthorizationServerJwkJdbcConfiguration {

    @Bean(name = EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME)
    @ConditionalOnBean({JdbcOperations.class, JwkProtector.class})
    @ConditionalOnMissingBean(name = {
            EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME,
            EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_REPOSITORY_BEAN_NAME
    })
    JwkManageService oauth2JwkManageService(JdbcOperations jdbcOperations,
                                            JwkProtector jwkProtector,
                                            EulerAuthorizationServerJwkProperties properties) {
        return new JdbcJwkManageService(
                jdbcOperations,
                jwkProtector,
                properties.getJdbc().getTableName());
    }
}
