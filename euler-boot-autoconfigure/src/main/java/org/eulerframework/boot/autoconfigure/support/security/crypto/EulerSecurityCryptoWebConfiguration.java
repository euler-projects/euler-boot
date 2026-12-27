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

import org.eulerframework.security.crypto.KeyMaterialGenerator;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.kms.DataEncryptionManageService;
import org.eulerframework.security.kms.web.CryptoKeyManagementController;
import org.eulerframework.security.kms.web.DataEncryptionManagementController;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.DispatcherServlet;

/**
 * Servlet web auto-configuration for the {@code euler.security.web.endpoint.crypto}
 * administrative REST endpoint suite.
 *
 * <p>Individual sub-resource controllers ({@link CryptoKeyManagementController}
 * at {@code <base-path>/keys} and {@link DataEncryptionManagementController} at
 * {@code <base-path>/encryption}) declare their own {@code @ConditionalOnBean}
 * and {@code @ConditionalOnMissingBean} guards at the {@code @Bean} method
 * level so each sub-capability can be overridden or activated independently
 * under the shared {@code base-path}.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({DispatcherServlet.class, CryptoKeyManagementController.class})
@ConditionalOnProperty(prefix = EulerSecurityCryptoEndpointProperties.PREFIX, name = "enabled", havingValue = "true")
class EulerSecurityCryptoWebConfiguration {

    @Bean
    @ConditionalOnBean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
    @ConditionalOnMissingBean(CryptoKeyManagementController.class)
    CryptoKeyManagementController cryptoKeyManagementController(
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
            JwkManageService jwkManageService,
            KeyMaterialGenerator keyMaterialGenerator,
            EulerSecurityCryptoEndpointProperties endpointProperties) {
        EulerSecurityCryptoSecurityConfiguration.normalizeBasePath(endpointProperties.getBasePath());
        return new CryptoKeyManagementController(jwkManageService, keyMaterialGenerator);
    }

    @Bean
    @ConditionalOnBean(DataEncryptionManageService.class)
    @ConditionalOnMissingBean(DataEncryptionManagementController.class)
    DataEncryptionManagementController dataEncryptionManagementController(
            DataEncryptionManageService dataEncryptionManageService,
            EulerSecurityCryptoEndpointProperties endpointProperties) {
        EulerSecurityCryptoSecurityConfiguration.normalizeBasePath(endpointProperties.getBasePath());
        return new DataEncryptionManagementController(dataEncryptionManageService);
    }
}
