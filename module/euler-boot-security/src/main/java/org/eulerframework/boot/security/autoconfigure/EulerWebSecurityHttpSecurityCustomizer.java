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
package org.eulerframework.boot.security.autoconfigure;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;

/**
 * Extension point allowing modular feature auto-configurations (such as OAuth2
 * client login) to contribute additional {@link HttpSecurity} configuration to
 * the default Euler Web {@code SecurityFilterChain} without introducing compile
 * or classpath coupling from {@code euler-boot-security} onto optional modules.
 */
@FunctionalInterface
public interface EulerWebSecurityHttpSecurityCustomizer {

    void customize(HttpSecurity http) throws Exception;
}
