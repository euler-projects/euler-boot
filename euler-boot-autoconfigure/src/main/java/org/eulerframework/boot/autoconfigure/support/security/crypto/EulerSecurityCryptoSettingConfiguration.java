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

import org.eulerframework.security.crypto.DataEncryptionManageService;
import org.eulerframework.security.crypto.DataEncryptionPolicySource;
import org.eulerframework.security.crypto.DataEncryptionSpec;
import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.KeyRepository;
import org.eulerframework.security.crypto.setting.SettingDataEncryptionManageService;
import org.eulerframework.setting.SettingService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Bridges {@code euler-security-crypto}'s {@link DataEncryptionManageService}
 * onto {@code euler-setting}'s {@link SettingService} whenever both a
 * {@link SettingService} bean (JDBC {@code sys_setting} or any user-supplied
 * {@code SettingStore}) and a {@link KeyManageService} bean are present.
 *
 * <p>Isolated behind {@code @ConditionalOnClass} so applications that exclude
 * {@code euler-setting} can still load {@link EulerSecurityCryptoAutoConfiguration}
 * without class-loading errors.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({SettingService.class, SettingDataEncryptionManageService.class})
class EulerSecurityCryptoSettingConfiguration {

    @Bean
    @ConditionalOnBean({SettingService.class, KeyManageService.class})
    @ConditionalOnMissingBean(DataEncryptionManageService.class)
    DataEncryptionManageService settingCryptoDataEncryptionManageService(
            SettingService settingService,
            KeyManageService keyManageService) {
        return new SettingDataEncryptionManageService(settingService, keyManageService);
    }

    @Bean
    @ConditionalOnBean(DataEncryptionManageService.class)
    @ConditionalOnMissingBean(DataEncryptionPolicySource.class)
    DataEncryptionPolicySource settingCryptoDataEncryptionPolicySource(
            DataEncryptionManageService dataEncryptionManageService,
            KeyRepository keyRepository,
            ObjectProvider<KeyManageService> keyManageServiceProvider,
            EulerSecurityCryptoProperties properties) {
        DataEncryptionSpec initialSpec = EulerSecurityCryptoRepositoryConfiguration.resolveInitialManagedSpec(
                properties.getEncryption(), keyRepository, keyManageServiceProvider.getIfAvailable());
        if (dataEncryptionManageService instanceof SettingDataEncryptionManageService settingBacked) {
            if (initialSpec.enabled()) {
                settingBacked.initializePolicyIfAbsent(initialSpec);
            }
            return settingBacked::getCachedPolicySpec;
        }
        return new org.eulerframework.security.crypto.ManagedDataEncryptionPolicySource(
                dataEncryptionManageService,
                initialSpec,
                properties.getCacheTtl());
    }
}
