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

import com.nimbusds.jose.jwk.JWK;
import org.eulerframework.boot.security.oauth2.server.authorization.autoconfigure.EulerAuthorizationServerJwkProperties.KeyDefinition;
import org.eulerframework.boot.security.oauth2.server.authorization.autoconfigure.util.JwkEntryParser;
import org.eulerframework.security.jwk.*;
import org.eulerframework.security.jwk.source.RepositoryJwkSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.convert.ApplicationConversionService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Role;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ResourceLoader;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.time.Duration;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;


/**
 * Auto-configuration that replaces Spring Boot's built-in
 * {@link com.nimbusds.jose.jwk.source.ImmutableJWKSet} with a {@link RepositoryJwkSource}
 * whenever OAuth2 JWKs are supplied via configuration
 * ({@code euler.security.oauth2.authorizationserver.jwk.keys}), an
 * {@code oauth2JwkManageService} bean (built-in JDBC KMS or custom remote KMS),
 * or an {@code oauth2JwkRepository} bean.
 * Unlike the immutable default, {@link RepositoryJwkSource} resolves JWKs dynamically from
 * an OAuth2-dedicated {@link JwkRepository} bean
 * ({@value #OAUTH2_JWK_REPOSITORY_BEAN_NAME}), kept isolated from the general
 * data-encryption {@code cryptoJwkRepository} bean.
 * <p>
 * This configuration also redefines the {@link NimbusJwtEncoder} bean so that it is
 * wired against the signing-only projection exposed by
 * {@link RepositoryJwkSource#signingJwkSource()}, which restricts signing candidates to
 * {@link JwkStatus#ACTIVE} entries holding a private key, and installs a deterministic
 * {@code JwkSelector} tie-breaker for the rare case where several candidates share the
 * same algorithm.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(RepositoryJwkSource.class)
@Conditional(OnOAuth2JwkConfiguredCondition.class)
@EnableConfigurationProperties(EulerAuthorizationServerJwkProperties.class)
public class EulerOAuth2AuthorizationServerJwkConfiguration {

    public static final String OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME = "oauth2JwkManageService";
    public static final String OAUTH2_JWK_REPOSITORY_BEAN_NAME = "oauth2JwkRepository";

    private static final Logger LOGGER = LoggerFactory.getLogger(EulerOAuth2AuthorizationServerJwkConfiguration.class);

    @Bean
    @ConditionalOnMissingBean(JwtEncoder.class)
    JwtEncoder jwtEncoder(RepositoryJwkSource jwkSource) {
        NimbusJwtEncoder jwtEncoder = new NimbusJwtEncoder(jwkSource.signingJwkSource());
        jwtEncoder.setJwkSelector(jwks -> jwks.stream()
                .filter(JWK::isPrivate)
                // Deterministic tie-breaker when several ACTIVE signing candidates
                // collide on the same algorithm:
                // newer iat wins; on identical iat, smaller kid (lexicographic) wins.
                .min(Comparator
                        .comparing(JWK::getIssueTime, Comparator.nullsLast(Comparator.reverseOrder()))
                        .thenComparing(JWK::getKeyID, Comparator.nullsLast(Comparator.naturalOrder())))
                .orElseThrow(() -> new JwtEncodingException(String.format(
                        "An error occurred while attempting to encode the Jwt: " +
                                "no ACTIVE signing key with a private key is available for algorithm [%s].",
                        jwks.isEmpty() ? "<none>" : jwks.getFirst().getAlgorithm()))));
        return jwtEncoder;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnMissingBean(RepositoryJwkSource.class)
    static class RepositoryJwkSourceConfiguration {
        @Bean
        @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
        RepositoryJwkSource repositoryJwkSource(
                @Qualifier(OAUTH2_JWK_REPOSITORY_BEAN_NAME) JwkRepository repository) {
            return new RepositoryJwkSource(repository);
        }

        private static final Duration DEFAULT_CACHE_TTL = Duration.ofSeconds(5);

        @Bean(name = OAUTH2_JWK_REPOSITORY_BEAN_NAME)
        @ConditionalOnMissingBean(name = OAUTH2_JWK_REPOSITORY_BEAN_NAME)
        @ConditionalOnBean(name = OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME)
        JwkRepository oauth2ManagedJwkRepository(
                @Qualifier(OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME) JwkManageService manageService,
                EulerAuthorizationServerJwkProperties props,
                Environment environment,
                ResourceLoader resourceLoader) {
            List<JwkEntry> initialEntries = parseJwkEntries(props.getKeys().values(), new JwkEntryParser(resourceLoader));
            ManagedJwkRepository repository = new ManagedJwkRepository(
                    manageService,
                    initialEntries,
                    props.getSeedMode(),
                    resolveCacheTtl(props.getCacheTtl(), environment));
            LOGGER.info("Managed OAuth2 JWK repository initialized with {} preconfigured jwks", initialEntries.size());
            return repository;
        }

        private static Duration resolveCacheTtl(Duration override, Environment environment) {
            if (override != null) {
                return override;
            }
            Duration vaultCacheTtl = new Binder(
                    ConfigurationPropertySources.get(environment),
                    null,
                    ApplicationConversionService.getSharedInstance())
                    .bind("euler.security.jwk.vault.cache-ttl", Duration.class)
                    .orElse(null);
            return vaultCacheTtl != null ? vaultCacheTtl : DEFAULT_CACHE_TTL;
        }

        @Bean(name = OAUTH2_JWK_REPOSITORY_BEAN_NAME)
        @ConditionalOnMissingBean(name = {
                OAUTH2_JWK_REPOSITORY_BEAN_NAME,
                OAUTH2_JWK_MANAGE_SERVICE_BEAN_NAME
        })
        JwkRepository oauth2InMemoryJwkRepository(EulerAuthorizationServerJwkProperties props,
                                                  ResourceLoader resourceLoader) {
            List<JwkEntry> initialEntries = parseJwkEntries(props.getKeys().values(), new JwkEntryParser(resourceLoader));
            InMemoryJwkRepository repository = new InMemoryJwkRepository(initialEntries);
            LOGGER.info("In memory OAuth2 JWK repository initialized with {} preconfigured jwks", initialEntries.size());
            return repository;
        }

        private static List<JwkEntry> parseJwkEntries(
                Collection<KeyDefinition> keyDefinitions,
                JwkEntryParser parser) {
            return keyDefinitions.stream()
                    .map(parser::parse)
                    .toList();
        }
    }
}
