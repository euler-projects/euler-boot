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

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * Configuration properties for the {@code euler-security-crypto} administrative
 * REST endpoint suite under prefix {@code euler.security.web.endpoint.crypto}.
 *
 * <p>Governs the root namespace for all current and future
 * {@code euler-security-crypto} endpoints ({@code <base-path>/encryption-policy},
 * {@code <base-path>/encryption-algorithms}, {@code <base-path>/encryption-keys},
 * defaulting to {@code /crypto/...}) and applies a unified authority policy
 * across {@code basePath} and {@code basePath/**}. KMS key-management endpoints
 * are configured independently under {@code euler.security.web.endpoint.kms}.
 *
 * <pre>{@code
 * euler:
 *   security:
 *     web:
 *       endpoint:
 *         crypto:
 *           enabled: false
 *           base-path: /crypto
 *           authorities:
 *             - root
 *             - admin
 * }</pre>
 */
@ConfigurationProperties(prefix = EulerSecurityCryptoEndpointProperties.PREFIX)
public class EulerSecurityCryptoEndpointProperties {

    public static final String PREFIX = "euler.security.web.endpoint.crypto";

    public static final String DEFAULT_BASE_PATH = "/crypto";

    public static final List<String> DEFAULT_AUTHORITIES = List.of("root", "admin");

    /**
     * Whether to expose the crypto administrative REST endpoints (when
     * {@code DataEncryptionPolicySource} and {@code cryptoJwkRepository} are
     * present) and enforce URL-level authorization on {@link #basePath} and
     * {@code basePath/**}.
     */
    private boolean enabled = false;

    /**
     * Root request path of the crypto administration REST endpoint suite (must
     * not end with {@code '/'}; sub-resources such as {@code /encryption-policy},
     * {@code /encryption-algorithms}, and {@code /encryption-keys} are mounted
     * beneath this prefix).
     */
    private String basePath = DEFAULT_BASE_PATH;

    /**
     * Authorities permitted to access any endpoint under {@code basePath} and
     * {@code basePath/**} when an Euler {@code SecurityFilterChain} is active.
     * Defaults to {@code ["root", "admin"]}; setting an empty list falls back to
     * requiring any authenticated user.
     */
    private List<String> authorities = new ArrayList<>(DEFAULT_AUTHORITIES);

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getBasePath() {
        return basePath;
    }

    public void setBasePath(String basePath) {
        this.basePath = basePath;
    }

    public List<String> getAuthorities() {
        return authorities;
    }

    public void setAuthorities(List<String> authorities) {
        this.authorities = authorities != null ? new ArrayList<>(authorities) : new ArrayList<>();
    }
}
