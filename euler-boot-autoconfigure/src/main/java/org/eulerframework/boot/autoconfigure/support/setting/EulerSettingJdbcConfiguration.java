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
package org.eulerframework.boot.autoconfigure.support.setting;

import org.eulerframework.setting.JdbcSettingStore;
import org.eulerframework.setting.SettingStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;

/**
 * Automatically wires {@link JdbcSettingStore} whenever {@link JdbcOperations}
 * is present in the application context and the application has not supplied
 * its own {@link SettingStore} bean.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(JdbcOperations.class)
class EulerSettingJdbcConfiguration {

    @Bean
    @ConditionalOnBean(JdbcOperations.class)
    @ConditionalOnMissingBean(SettingStore.class)
    SettingStore jdbcSettingStore(JdbcOperations jdbcOperations,
                                  EulerSettingProperties properties) {
        return new JdbcSettingStore(
                jdbcOperations,
                properties.getJdbc().getTableName());
    }
}
