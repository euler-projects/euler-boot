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
package org.eulerframework.boot.security.oauth2.server.authorization.autoconfigure;

import org.springframework.boot.autoconfigure.condition.AnyNestedCondition;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.context.annotation.Conditional;

/**
 * Activates {@link EulerOAuth2AuthorizationServerJwkConfiguration} whenever
 * OAuth2 JWK management is configured through any supported source:
 * <ul>
 *   <li>Static/seed entries declared under
 *       {@code euler.security.oauth2.authorizationserver.jwk.keys};</li>
 *   <li>An {@code oauth2JwkManageService} bean (either auto-configured via
 *       {@code euler.security.jwk.vault.master-keys} + JDBC or supplied by a custom
 *       remote KMS integration);</li>
 *   <li>A user-supplied {@code oauth2JwkRepository} bean.</li>
 * </ul>
 *
 * <p>When none of these are present, Spring Authorization Server falls back to
 * its default randomly generated {@code ImmutableJWKSet}.
 */
class OnOAuth2JwkConfiguredCondition extends AnyNestedCondition {

    OnOAuth2JwkConfiguredCondition() {
        super(ConfigurationPhase.REGISTER_BEAN);
    }

    @Conditional(OnJwkKeysConfiguredCondition.class)
    static class KeysConfigured {
    }

    @ConditionalOnBean(name = EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME)
    static class ManageServicePresent {
    }

    @ConditionalOnBean(name = EulerOAuth2AuthorizationServerJwkConfiguration.OAUTH2_JWK_REPOSITORY_BEAN_NAME)
    static class RepositoryPresent {
    }
}
