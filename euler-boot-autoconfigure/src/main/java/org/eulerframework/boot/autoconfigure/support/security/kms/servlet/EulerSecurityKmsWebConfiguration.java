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
package org.eulerframework.boot.autoconfigure.support.security.kms.servlet;

import org.eulerframework.boot.autoconfigure.support.security.crypto.EulerSecurityCryptoAutoConfiguration;
import org.eulerframework.boot.autoconfigure.support.security.kms.EulerSecurityKmsEndpointProperties;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.jwk.web.servlet.JwkManagementEndpoint;
import org.springframework.beans.factory.annotation.Qualifier;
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
 * Servlet web auto-configuration for the {@code euler.security.web.endpoint.kms}
 * administrative REST endpoint suite.
 *
 * <p>Mounts a dedicated {@link JwkManagementEndpoint} (bean name
 * {@value #KMS_KEY_MANAGEMENT_ENDPOINT_BEAN_NAME}, keeping it isolated from
 * any additional {@link JwkManagementEndpoint} instances bound to other
 * keystores) as a functional WebMVC {@link RouterFunction} under
 * {@code <base-path>/keys} (default {@code /kms/keys}) whenever the
 * {@code cryptoJwkManageService} bean is present.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({DispatcherServlet.class, RouterFunction.class, JwkManagementEndpoint.class})
@ConditionalOnProperty(prefix = EulerSecurityKmsEndpointProperties.PREFIX, name = "enabled", havingValue = "true")
class EulerSecurityKmsWebConfiguration {

    static final String KMS_KEY_MANAGEMENT_ENDPOINT_BEAN_NAME = "kmsKeyManagementEndpoint";
    static final String KMS_KEY_ROUTER_FUNCTION_BEAN_NAME = "kmsKeyManagementRouterFunction";

    @Bean(name = KMS_KEY_MANAGEMENT_ENDPOINT_BEAN_NAME)
    @ConditionalOnBean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
    @ConditionalOnMissingBean(name = KMS_KEY_MANAGEMENT_ENDPOINT_BEAN_NAME)
    JwkManagementEndpoint kmsKeyManagementEndpoint(
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
            JwkManageService jwkManageService) {
        return new JwkManagementEndpoint(jwkManageService);
    }

    @Bean(name = KMS_KEY_ROUTER_FUNCTION_BEAN_NAME)
    @ConditionalOnBean(name = KMS_KEY_MANAGEMENT_ENDPOINT_BEAN_NAME)
    @ConditionalOnMissingBean(name = KMS_KEY_ROUTER_FUNCTION_BEAN_NAME)
    RouterFunction<ServerResponse> kmsKeyManagementRouterFunction(
            @Qualifier(KMS_KEY_MANAGEMENT_ENDPOINT_BEAN_NAME) JwkManagementEndpoint endpoint,
            EulerSecurityKmsEndpointProperties endpointProperties) {
        String normalizedBasePath = EulerSecurityKmsSecurityConfiguration.normalizeBasePath(
                endpointProperties.getBasePath());
        String mountPath = "/".equals(normalizedBasePath)
                ? "/keys"
                : normalizedBasePath + "/keys";
        return endpoint.routerFunction(mountPath);
    }
}
