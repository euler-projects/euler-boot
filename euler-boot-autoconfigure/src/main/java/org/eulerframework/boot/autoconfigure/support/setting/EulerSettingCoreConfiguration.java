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

import com.google.common.base.Ticker;
import org.eulerframework.setting.DefaultSettingService;
import org.eulerframework.setting.JacksonSettingSerializer;
import org.eulerframework.setting.LocalSettingChangeNotifier;
import org.eulerframework.setting.SettingChangeNotifier;
import org.eulerframework.setting.SettingSerializer;
import org.eulerframework.setting.SettingService;
import org.eulerframework.setting.SettingStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.json.JsonMapper;

@Configuration(proxyBeanMethods = false)
class EulerSettingCoreConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(JsonMapper.class)
    static class JacksonSerializerConfiguration {

        @Bean
        @ConditionalOnBean(SettingStore.class)
        @ConditionalOnMissingBean(SettingSerializer.class)
        SettingSerializer jacksonSettingSerializer() {
            return new JacksonSettingSerializer();
        }
    }

    @Bean
    @ConditionalOnBean(SettingStore.class)
    @ConditionalOnMissingBean(SettingChangeNotifier.class)
    SettingChangeNotifier localSettingChangeNotifier() {
        return new LocalSettingChangeNotifier();
    }

    @Bean
    @ConditionalOnBean({SettingStore.class, SettingSerializer.class, SettingChangeNotifier.class})
    @ConditionalOnMissingBean(SettingService.class)
    SettingService settingService(SettingStore settingStore,
                                  SettingSerializer settingSerializer,
                                  SettingChangeNotifier settingChangeNotifier,
                                  EulerSettingProperties properties) {
        return new DefaultSettingService(
                settingStore,
                settingSerializer,
                settingChangeNotifier,
                properties.getCacheTtl(),
                properties.getMaximumCacheSize(),
                Ticker.systemTicker());
    }
}
