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

import org.eulerframework.security.crypto.KeyProtector;
import org.eulerframework.security.jwk.JdbcJwkManageService;
import org.eulerframework.security.jwk.JwkManageService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;

/**
 * Wires an OAuth2-dedicated {@link JdbcJwkManageService} (defaulting to the
 * {@code oauth2_jwk} table) when
 * {@code euler.security.oauth2.authorizationserver.jwk.storage=jdbc}.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({JdbcOperations.class, JdbcJwkManageService.class, KeyProtector.class})
@ConditionalOnProperty(prefix = EulerAuthorizationServerJwkProperties.PREFIX, name = "storage", havingValue = "jdbc")
@EnableConfigurationProperties(EulerAuthorizationServerJwkProperties.class)
class EulerOAuth2AuthorizationServerJwkJdbcConfiguration {

    @Bean
    @ConditionalOnMissingBean(JwkManageService.class)
    JwkManageService oauth2JdbcJwkManageService(JdbcOperations jdbcOperations,
                                                ObjectProvider<KeyProtector> keyProtectorProvider,
                                                EulerAuthorizationServerJwkProperties properties) {
        KeyProtector keyProtector = keyProtectorProvider.getIfAvailable();
        if (keyProtector == null) {
            throw new IllegalStateException(EulerAuthorizationServerJwkProperties.PREFIX
                    + ".storage=jdbc requires a KeyProtector bean — configure euler.security.crypto.master-keys "
                    + "(with an entry having 'primary: true') or provide a custom KeyProtector bean");
        }
        return new JdbcJwkManageService(
                jdbcOperations,
                keyProtector,
                properties.getJdbc().getTableName());
    }
}
