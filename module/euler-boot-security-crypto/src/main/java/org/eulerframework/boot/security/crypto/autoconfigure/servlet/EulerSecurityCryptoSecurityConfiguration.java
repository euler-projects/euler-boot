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
package org.eulerframework.boot.security.crypto.autoconfigure.servlet;

import org.eulerframework.boot.security.autoconfigure.EulerAuthorizeHttpRequestsCustomizer;
import org.eulerframework.boot.security.crypto.autoconfigure.EulerSecurityCryptoEndpointProperties;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.util.StringUtils;

import java.util.List;

/**
 * Contributes URL-level authorization rules for the
 * {@code euler.security.web.endpoint.crypto} administrative endpoint namespace
 * ({@code <base-path>} and {@code <base-path>/**}, covering
 * {@code /encryption-policy}, {@code /encryption-algorithms},
 * {@code /encryption-keys}, and future crypto endpoints) to Euler-managed
 * {@code SecurityFilterChain} beans whenever
 * {@code euler.security.web.endpoint.crypto.enabled=true} and Spring Security
 * Web is present on the classpath.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({HttpSecurity.class, EulerAuthorizeHttpRequestsCustomizer.class})
@ConditionalOnProperty(
        prefix = EulerSecurityCryptoEndpointProperties.PREFIX,
        name = "enabled",
        havingValue = "true")
class EulerSecurityCryptoSecurityConfiguration {

    @Bean
    EulerAuthorizeHttpRequestsCustomizer cryptoEndpointAuthorizeHttpRequestsCustomizer(
            EulerSecurityCryptoEndpointProperties endpointProperties) {
        String normalizedBasePath = normalizeBasePath(endpointProperties.getBasePath());
        String[] matchers = "/".equals(normalizedBasePath)
                ? new String[]{"/**"}
                : new String[]{normalizedBasePath, normalizedBasePath + "/**"};
        String[] authorities = resolveAuthorities(endpointProperties.getAuthorities());
        return authorize -> {
            if (authorities.length > 0) {
                authorize.requestMatchers(matchers).hasAnyAuthority(authorities);
            }
            else {
                authorize.requestMatchers(matchers).authenticated();
            }
        };
    }

    static String normalizeBasePath(String basePath) {
        if (!StringUtils.hasText(basePath)) {
            throw new IllegalStateException(
                    EulerSecurityCryptoEndpointProperties.PREFIX + ".base-path must not be blank");
        }
        String path = basePath.trim();
        if (path.length() > 1 && path.endsWith("/")) {
            throw new IllegalStateException(
                    EulerSecurityCryptoEndpointProperties.PREFIX + ".base-path must not end with '/': '"
                            + basePath + "'");
        }
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        return path;
    }

    static String[] resolveAuthorities(List<String> configured) {
        if (configured == null || configured.isEmpty()) {
            return new String[0];
        }
        return configured.stream()
                .filter(StringUtils::hasText)
                .map(String::trim)
                .distinct()
                .toArray(String[]::new);
    }
}
