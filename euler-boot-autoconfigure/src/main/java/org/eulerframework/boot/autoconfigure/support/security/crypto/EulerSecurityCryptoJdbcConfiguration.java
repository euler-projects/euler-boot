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

import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.vault.JdbcJwkManageService;
import org.eulerframework.security.jwk.vault.JwkProtector;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;

/**
 * Automatically wires a crypto-dedicated {@link JdbcJwkManageService}
 * (default table {@code crypto_key}, registered under bean name
 * {@value EulerSecurityCryptoAutoConfiguration#CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME}
 * so it remains strictly isolated from other domain keystores such as
 * {@code oauth2JwkManageService}) whenever {@code spring-jdbc} is on the
 * classpath, both {@link JdbcOperations} and {@link JwkProtector} beans exist,
 * and the application has not supplied its own {@code cryptoJwkManageService}
 * or {@code cryptoJwkRepository} bean.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({JdbcOperations.class, JdbcJwkManageService.class, JwkProtector.class})
class EulerSecurityCryptoJdbcConfiguration {

    @Bean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
    @ConditionalOnBean({JdbcOperations.class, JwkProtector.class})
    @ConditionalOnMissingBean(name = {
            EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME,
            EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME
    })
    JwkManageService cryptoJwkManageService(JdbcOperations jdbcOperations,
                                            JwkProtector jwkProtector,
                                            EulerSecurityCryptoProperties properties) {
        return new JdbcJwkManageService(
                jdbcOperations,
                jwkProtector,
                properties.getJwk().getJdbc().getTableName());
    }
}
