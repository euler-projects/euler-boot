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

import org.eulerframework.security.crypto.JdbcKeyManageService;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyMaterialGenerator;
import org.eulerframework.security.crypto.KeyProtector;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;

@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(JdbcOperations.class)
@ConditionalOnProperty(prefix = EulerSecurityCryptoProperties.PREFIX, name = "storage", havingValue = "jdbc")
class EulerSecurityCryptoJdbcConfiguration {

    @Bean
    @ConditionalOnMissingBean(KeyManageService.class)
    KeyManageService jdbcCryptoKeyManageService(JdbcOperations jdbcOperations,
                                                ObjectProvider<KeyProtector> keyProtectorProvider,
                                                KeyMaterialGenerator keyMaterialGenerator,
                                                EulerSecurityCryptoProperties properties) {
        KeyProtector keyProtector = keyProtectorProvider.getIfAvailable();
        if (keyProtector == null) {
            throw new IllegalStateException(EulerSecurityCryptoProperties.PREFIX
                    + ".master-keys is required when storage=jdbc — configure at least one entry with 'primary: true' or provide a custom KeyProtector bean");
        }
        return new JdbcKeyManageService(
                jdbcOperations,
                keyProtector,
                keyMaterialGenerator,
                properties.getJdbc().getTableName());
    }
}
