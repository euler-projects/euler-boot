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
package org.eulerframework.boot.web.autoconfigure;

import jakarta.servlet.ServletContext;
import org.eulerframework.boot.autoconfigure.EulerAutoConfiguration;
import org.eulerframework.context.support.ClassPathReloadableResourceBundleMessageSource;
import org.junit.Test;
import org.springframework.boot.autoconfigure.context.MessageSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.context.MessageSourceProperties;
import org.springframework.boot.autoconfigure.web.WebProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.servlet.autoconfigure.MultipartProperties;
import org.springframework.boot.webmvc.error.DefaultErrorAttributes;
import org.springframework.boot.webmvc.error.ErrorAttributes;
import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MapPropertySource;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class EulerWebSupportAutoConfigurationTests {

    @Test
    public void coexistsWithSpringBootMessageSourceAutoConfigurationWithoutDuplicatePropertiesBean() {
        try (AnnotationConfigWebApplicationContext ctx = new AnnotationConfigWebApplicationContext()) {
            ctx.setServletContext(stubServletContext());
            String tmpDir = System.getProperty("java.io.tmpdir");
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "euler.application.runtime-path", tmpDir,
                    "euler.application.temp-path", tmpDir,
                    "spring.messages.basename", "i18n/messages",
                    "spring.messages.use-code-as-default-message", "true"
            )));
            ctx.register(
                    TestWebDepsConfig.class,
                    EulerAutoConfiguration.class,
                    EulerWebSupportAutoConfiguration.class,
                    MessageSourceAutoConfiguration.class);
            ctx.refresh();

            assertEquals(1, ctx.getBeansOfType(MessageSourceProperties.class).size());
            MessageSourceProperties props = ctx.getBean(MessageSourceProperties.class);
            assertEquals(java.util.List.of("i18n/messages"), props.getBasename());
            assertTrue(props.isUseCodeAsDefaultMessage());
            assertTrue(ctx.getBean(MessageSource.class) instanceof ClassPathReloadableResourceBundleMessageSource);
        }
    }

    private static ServletContext stubServletContext() {
        return (ServletContext) Proxy.newProxyInstance(
                EulerWebSupportAutoConfigurationTests.class.getClassLoader(),
                new Class<?>[]{ServletContext.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getContextPath" -> "";
                    case "getAttributeNames", "getInitParameterNames" -> Collections.emptyEnumeration();
                    case "getAttribute", "getInitParameter" -> null;
                    case "getMajorVersion" -> 6;
                    case "getMinorVersion" -> 1;
                    default -> null;
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties({WebProperties.class, MultipartProperties.class})
    static class TestWebDepsConfig {

        @Bean
        ErrorAttributes errorAttributes() {
            return new DefaultErrorAttributes();
        }
    }
}
