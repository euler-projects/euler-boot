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
package org.eulerframework.boot.autoconfigure.support.setting;

import org.eulerframework.setting.DefaultSettingService;
import org.eulerframework.setting.JdbcSettingStore;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Configuration properties for the {@code euler-setting} runtime setting stack
 * under prefix {@code euler.setting}.
 *
 * <pre>{@code
 * euler:
 *   setting:
 *     storage: in-memory      # in-memory (default, inactive unless custom SettingStore bean exists) | jdbc
 *     cache-ttl: 5s
 *     maximum-cache-size: 1024
 *     jdbc:
 *       table-name: sys_setting
 * }</pre>
 */
@ConfigurationProperties(prefix = EulerSettingProperties.PREFIX)
public class EulerSettingProperties {

    public static final String PREFIX = "euler.setting";

    /**
     * Built-in backing store mode when no custom {@code SettingStore} bean is
     * declared: {@link StorageType#IN_MEMORY} (default — keeps persistent
     * setting management inactive out of the box) or {@link StorageType#JDBC}.
     */
    private StorageType storage = StorageType.IN_MEMORY;

    /**
     * Guava {@code expireAfterWrite} TTL used by {@link DefaultSettingService}.
     */
    private Duration cacheTtl = DefaultSettingService.DEFAULT_CACHE_TTL;

    /**
     * Maximum number of deserialized setting entries cached in memory per node.
     */
    private long maximumCacheSize = DefaultSettingService.DEFAULT_MAXIMUM_CACHE_SIZE;

    /**
     * JDBC store settings used when {@code storage=jdbc}.
     */
    private final Jdbc jdbc = new Jdbc();

    public StorageType getStorage() {
        return storage;
    }

    public void setStorage(StorageType storage) {
        this.storage = storage;
    }

    public Duration getCacheTtl() {
        return cacheTtl;
    }

    public void setCacheTtl(Duration cacheTtl) {
        this.cacheTtl = cacheTtl;
    }

    public long getMaximumCacheSize() {
        return maximumCacheSize;
    }

    public void setMaximumCacheSize(long maximumCacheSize) {
        this.maximumCacheSize = maximumCacheSize;
    }

    public Jdbc getJdbc() {
        return jdbc;
    }

    public enum StorageType {
        IN_MEMORY,
        JDBC
    }

    public static class Jdbc {

        private String tableName = JdbcSettingStore.DEFAULT_TABLE_NAME;

        public String getTableName() {
            return tableName;
        }

        public void setTableName(String tableName) {
            this.tableName = tableName;
        }
    }
}
