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

import org.eulerframework.boot.autoconfigure.support.security.kms.EulerSecurityKmsEndpointProperties;
import org.eulerframework.security.kms.web.servlet.KmsKeyManagementEndpoint;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Import;

/**
 * Web auto-configuration for the {@code euler-security-kms} administrative
 * REST endpoints under {@code euler.security.web.endpoint.kms}.
 *
 * <p>Ordered strictly after {@code EulerSecurityKmsAutoConfiguration} and
 * {@code EulerSecurityCryptoAutoConfiguration} so backing
 * {@code JwkManageService} beans are already registered before web endpoint
 * conditions are evaluated, and strictly before
 * {@code EulerSecurityWebAutoConfiguration} so URL authorization rules are
 * contributed to the Euler-managed {@code SecurityFilterChain}.
 */
@AutoConfiguration(
        afterName = {
                "org.eulerframework.boot.autoconfigure.support.security.kms.EulerSecurityKmsAutoConfiguration",
                "org.eulerframework.boot.autoconfigure.support.security.crypto.EulerSecurityCryptoAutoConfiguration"
        },
        beforeName = {
                "org.eulerframework.boot.autoconfigure.support.security.servlet.EulerSecurityWebAutoConfiguration"
        }
)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(KmsKeyManagementEndpoint.class)
@EnableConfigurationProperties(EulerSecurityKmsEndpointProperties.class)
@Import({
        EulerSecurityKmsWebConfiguration.class,
        EulerSecurityKmsSecurityConfiguration.class
})
public class EulerSecurityKmsWebAutoConfiguration {
}
