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
package org.eulerframework.boot.autoconfigure.support.security.jwk.vault;

import org.eulerframework.security.jwk.vault.JwkProtector;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Import;

/**
 * Auto-configuration for the shared built-in JWK Vault protection
 * infrastructure under {@code euler.security.jwk.vault}.
 *
 * <p>Provides the shared {@link JwkProtector} bean (KEK envelope protection)
 * whenever {@code euler.security.jwk.vault.master-keys} is configured, as well
 * as shared defaults (such as {@code euler.security.jwk.vault.cache-ttl})
 * consumed by domain-level keystores ({@code euler.security.crypto.jwk} and
 * {@code euler.security.oauth2.authorizationserver.jwk}) without coupling
 * those consumer domains to each other.
 */
@AutoConfiguration
@ConditionalOnClass(JwkProtector.class)
@EnableConfigurationProperties(EulerSecurityJwkVaultProperties.class)
@Import(EulerSecurityJwkVaultProtectorConfiguration.class)
public class EulerSecurityJwkVaultAutoConfiguration {
}
