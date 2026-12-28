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
package org.eulerframework.boot.autoconfigure.support.security.crypto.servlet;

import org.eulerframework.boot.autoconfigure.support.security.crypto.EulerSecurityCryptoEndpointProperties;
import org.eulerframework.security.crypto.DataEncryptionManageService;
import org.eulerframework.security.crypto.web.servlet.DataEncryptionManagementEndpoint;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * Servlet web auto-configuration for the {@code euler.security.web.endpoint.crypto}
 * administrative REST endpoint suite.
 *
 * <p>Mounts {@link DataEncryptionManagementEndpoint} as a functional WebMVC
 * {@link RouterFunction} under {@code <base-path>/encryption} (default
 * {@code /crypto/encryption}) whenever a
 * {@link DataEncryptionManageService} bean is present, regardless of which KMS
 * implementation supplies the keys.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({DispatcherServlet.class, RouterFunction.class, DataEncryptionManagementEndpoint.class})
@ConditionalOnProperty(prefix = EulerSecurityCryptoEndpointProperties.PREFIX, name = "enabled", havingValue = "true")
class EulerSecurityCryptoWebConfiguration {

    static final String DATA_ENCRYPTION_ROUTER_FUNCTION_BEAN_NAME = "dataEncryptionManagementRouterFunction";

    @Bean
    @ConditionalOnBean(DataEncryptionManageService.class)
    @ConditionalOnMissingBean(DataEncryptionManagementEndpoint.class)
    DataEncryptionManagementEndpoint dataEncryptionManagementEndpoint(
            DataEncryptionManageService dataEncryptionManageService) {
        return new DataEncryptionManagementEndpoint(dataEncryptionManageService);
    }

    @Bean(name = DATA_ENCRYPTION_ROUTER_FUNCTION_BEAN_NAME)
    @ConditionalOnBean(DataEncryptionManagementEndpoint.class)
    @ConditionalOnMissingBean(name = DATA_ENCRYPTION_ROUTER_FUNCTION_BEAN_NAME)
    RouterFunction<ServerResponse> dataEncryptionManagementRouterFunction(
            DataEncryptionManagementEndpoint endpoint,
            EulerSecurityCryptoEndpointProperties endpointProperties) {
        String normalizedBasePath = EulerSecurityCryptoSecurityConfiguration.normalizeBasePath(
                endpointProperties.getBasePath());
        String mountPath = "/".equals(normalizedBasePath)
                ? "/encryption"
                : normalizedBasePath + "/encryption";
        return endpoint.routerFunction(mountPath);
    }
}
