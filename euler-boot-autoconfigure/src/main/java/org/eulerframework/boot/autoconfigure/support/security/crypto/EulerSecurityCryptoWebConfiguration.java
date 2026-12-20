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

import org.eulerframework.security.crypto.KeyManageService;
import org.eulerframework.security.crypto.web.CryptoKeyManagementController;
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
 * <p>Individual sub-resource controllers (such as {@link CryptoKeyManagementController}
 * at {@code <base-path>/keys}, and future data-encryption management controllers
 * under {@code <base-path>/...}) declare their own {@code @ConditionalOnBean} and
 * {@code @ConditionalOnMissingBean} guards at the {@code @Bean} method level so
 * each sub-capability can be overridden or activated independently under the
 * shared {@code base-path}.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(DispatcherServlet.class)
@ConditionalOnProperty(prefix = EulerSecurityCryptoEndpointProperties.PREFIX, name = "enabled", havingValue = "true")
class EulerSecurityCryptoWebConfiguration {

    @Bean
    @ConditionalOnBean(KeyManageService.class)
    @ConditionalOnMissingBean(CryptoKeyManagementController.class)
    CryptoKeyManagementController cryptoKeyManagementController(
            KeyManageService keyManageService,
            EulerSecurityCryptoEndpointProperties endpointProperties) {
        EulerSecurityCryptoSecurityConfiguration.normalizeBasePath(endpointProperties.getBasePath());
        return new CryptoKeyManagementController(keyManageService);
    }
}
