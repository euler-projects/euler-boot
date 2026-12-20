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
package org.eulerframework.boot.autoconfigure.support.security;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;

/**
 * Strategy interface for contributing request-level authorization rules to
 * Euler-managed {@link org.springframework.security.web.SecurityFilterChain}
 * beans prior to their terminal {@code anyRequest().authenticated()} fallback.
 *
 * <p>Used by optional subsystems (such as {@code euler-security-crypto}'s
 * administrative REST endpoint) that remain free of {@code spring-security-core}
 * method-security annotations at the library layer while requiring URL-level
 * authority enforcement when auto-configured into a Spring Security application.
 */
@FunctionalInterface
public interface EulerAuthorizeHttpRequestsCustomizer {

    /**
     * Registers request-matcher authorization rules before the filter chain's
     * catch-all {@code anyRequest()} rule is appended.
     *
     * @param authorize the {@link HttpSecurity#authorizeHttpRequests} registry
     */
    void customize(AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry authorize);
}
