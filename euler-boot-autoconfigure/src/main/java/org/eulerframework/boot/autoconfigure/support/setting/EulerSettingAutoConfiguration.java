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
 * <h2>Extensibility model</h2>
 * <ul>
 *   <li>When {@code euler.setting.storage=jdbc}, wires {@link JdbcSettingStore}
 *       (backed by {@code sys_setting} via pure {@code JdbcOperations}) as the
 *       default {@link SettingStore}.</li>
 *   <li>Applications can implement any custom {@link SettingStore} bean (for
 *       example Redis, MongoDB, JPA, Consul, or Nacos) — even without setting
 *       {@code euler.setting.storage=jdbc} — and this configuration will
 *       automatically assemble {@link SettingSerializer},
 *       {@link SettingChangeNotifier}, and {@link DefaultSettingService} around
 *       it.</li>
 *   <li>Applications can also independently replace {@link SettingSerializer},
 *       {@link SettingChangeNotifier} (e.g. Redis Pub/Sub cross-node broadcast),
 *       or {@link SettingService} via standard {@code @Bean} definitions.</li>
 *   <li>When {@code euler.setting.storage=in-memory} (the default) and no custom
 *       {@link SettingStore} bean is declared, no {@link SettingService} bean is
 *       activated so unconfigured applications require no {@code sys_setting}
 *       table.</li>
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
        EulerSettingCoreConfiguration.class
})
public class EulerSettingAutoConfiguration {
}
