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
import org.eulerframework.security.crypto.keygen.DefaultKeyMaterialGenerator;
import org.eulerframework.security.crypto.keygen.KeyMaterialGenerator;
import org.eulerframework.security.jwk.JwkManageService;
import org.eulerframework.security.kms.web.servlet.KmsKeyManagementEndpoint;
import org.springframework.beans.factory.ObjectProvider;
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
 * <p>Mounts {@link KmsKeyManagementEndpoint} as a functional WebMVC
 * {@link RouterFunction} under {@code <base-path>/keys} (default
 * {@code /kms/keys}) whenever {@code euler-security-kms} is on the
 * classpath and the {@code cryptoJwkManageService} bean is present.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({DispatcherServlet.class, RouterFunction.class, KmsKeyManagementEndpoint.class})
@ConditionalOnProperty(prefix = EulerSecurityKmsEndpointProperties.PREFIX, name = "enabled", havingValue = "true")
class EulerSecurityKmsWebConfiguration {

    static final String KMS_KEY_ROUTER_FUNCTION_BEAN_NAME = "kmsKeyManagementRouterFunction";

    @Bean
    @ConditionalOnBean(name = EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
    @ConditionalOnMissingBean(KmsKeyManagementEndpoint.class)
    KmsKeyManagementEndpoint kmsKeyManagementEndpoint(
            @Qualifier(EulerSecurityCryptoAutoConfiguration.CRYPTO_JWK_MANAGE_SERVICE_BEAN_NAME)
            JwkManageService jwkManageService,
            ObjectProvider<KeyMaterialGenerator> keyMaterialGeneratorProvider) {
        return new KmsKeyManagementEndpoint(
                jwkManageService,
                keyMaterialGeneratorProvider.getIfAvailable(DefaultKeyMaterialGenerator::new));
    }

    @Bean(name = KMS_KEY_ROUTER_FUNCTION_BEAN_NAME)
    @ConditionalOnBean(KmsKeyManagementEndpoint.class)
    @ConditionalOnMissingBean(name = KMS_KEY_ROUTER_FUNCTION_BEAN_NAME)
    RouterFunction<ServerResponse> kmsKeyManagementRouterFunction(
            KmsKeyManagementEndpoint endpoint,
            EulerSecurityKmsEndpointProperties endpointProperties) {
        String normalizedBasePath = EulerSecurityKmsSecurityConfiguration.normalizeBasePath(
                endpointProperties.getBasePath());
        String mountPath = "/".equals(normalizedBasePath)
                ? "/keys"
                : normalizedBasePath + "/keys";
        return endpoint.routerFunction(mountPath);
    }
}
