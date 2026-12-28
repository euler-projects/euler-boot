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
import org.eulerframework.security.crypto.SettingDataEncryptionManageService;
import org.eulerframework.security.jwk.JwkRepository;
import org.eulerframework.setting.SettingService;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Bridges {@code euler-security-crypto}'s {@link DataEncryptionManageService} onto
 * {@code euler-setting}'s {@link SettingService} whenever both a
 * {@link SettingService} bean and the crypto-dedicated
 * {@value EulerSecurityCryptoAutoConfiguration#CRYPTO_JWK_REPOSITORY_BEAN_NAME}
 * bean are present.
 *
 * <p>Strictly qualified by bean name
 * {@value EulerSecurityCryptoAutoConfiguration#CRYPTO_JWK_REPOSITORY_BEAN_NAME}
 * so peer domain repositories (such as OAuth2's {@code oauth2JwkRepository})
 * never cross-wire into data-encryption policy management.
 *
 * <p>Isolated behind {@code @ConditionalOnClass} so applications that exclude
 * {@code euler-setting} can still load {@link EulerSecurityCryptoAutoConfiguration}
 * without class-loading errors.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({SettingService.class, SettingDataEncryptionManageService.class})
@ConditionalOnBean(SettingService.class)
class EulerSecurityCryptoSettingConfiguration {

    @Bean
    @ConditionalOnBean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
    @ConditionalOnMissingBean(DataEncryptionManageService.class)
    DataEncryptionManageService settingCryptoDataEncryptionManageService(
            SettingService settingService,
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_REPOSITORY_BEAN_NAME)
            JwkRepository jwkRepository) {
        return new SettingDataEncryptionManageService(settingService, jwkRepository);
    }
}
