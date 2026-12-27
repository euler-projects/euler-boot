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

import org.eulerframework.setting.DefaultSettingService;
import org.eulerframework.setting.JdbcSettingStore;
import org.eulerframework.setting.SettingChangeNotifier;
import org.eulerframework.setting.SettingSerializer;
import org.eulerframework.setting.SettingService;
import org.eulerframework.setting.SettingStore;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Import;

/**
 * Auto-configuration for the extensible {@code euler-setting} runtime setting
 * stack under {@code euler.setting}.
 *
 * <h2>Bean-driven extensibility model</h2>
 * <ul>
 *   <li>Applications can declare any custom {@link SettingStore} bean (for
 *       example Redis, MongoDB, JPA, Consul, or Nacos) and both built-in stores
 *       back off automatically.</li>
 *   <li>Otherwise, when a {@code JdbcOperations} bean is present, wires
 *       {@link JdbcSettingStore} (backed by {@code sys_setting} via pure
 *       {@code spring-jdbc}); when no {@code JdbcOperations} bean is available,
 *       falls back to {@link org.eulerframework.setting.InMemorySettingStore}.</li>
 *   <li>Applications can also independently replace {@link SettingSerializer},
 *       {@link SettingChangeNotifier} (e.g. Redis Pub/Sub cross-node broadcast),
 *       or {@link SettingService} via standard {@code @Bean} definitions.</li>
 * </ul>
 */
@AutoConfiguration(
        afterName = {
                "org.springframework.boot.autoconfigure.jdbc.JdbcTemplateAutoConfiguration",
                "org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration"
        },
        beforeName = {
                "org.eulerframework.boot.autoconfigure.support.security.crypto.EulerSecurityCryptoAutoConfiguration"
        }
)
@ConditionalOnClass(SettingService.class)
@EnableConfigurationProperties(EulerSettingProperties.class)
@Import({
        EulerSettingJdbcConfiguration.class,
        EulerSettingInMemoryConfiguration.class,
        EulerSettingCoreConfiguration.class
})
public class EulerSettingAutoConfiguration {
}
