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

import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.Map;

/**
 * Matches when {@code euler.security.jwk.vault.master-keys} declares at least
 * one Master Key (KEK) entry.
 */
class OnMasterKeysConfiguredCondition implements Condition {

    private static final ConfigurationPropertyName MASTER_KEYS =
            ConfigurationPropertyName.of(EulerSecurityJwkVaultProperties.PREFIX + ".master-keys");

    private static final Bindable<Map<String, Object>> MASTER_KEYS_BINDABLE =
            Bindable.mapOf(String.class, Object.class);

    @Override
    public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
        Binder binder = Binder.get(context.getEnvironment());
        return binder.bind(MASTER_KEYS, MASTER_KEYS_BINDABLE)
                .map(map -> !map.isEmpty())
                .orElse(false);
    }
}
