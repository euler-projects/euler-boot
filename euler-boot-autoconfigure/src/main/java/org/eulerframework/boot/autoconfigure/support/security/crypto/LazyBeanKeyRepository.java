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

import org.eulerframework.security.crypto.KeyEntry;
import org.eulerframework.security.crypto.KeyRepository;
import org.springframework.beans.factory.ObjectProvider;

import java.util.Objects;

/**
 * Deferred {@link KeyRepository} adapter injected into {@code cryptoDataCipher}
 * so JPA {@code AttributeConverter} beans instantiated while Hibernate is
 * building {@code EntityManagerFactory} do not prematurely trigger creation of
 * {@code ManagedKeyRepository} -> {@code KeyManageService} ->
 * {@code TransactionOperations} -> {@code JpaTransactionManager} ->
 * {@code EntityManagerFactory}.
 *
 * <p>The backing {@link KeyRepository} bean itself remains a non-lazy singleton,
 * so Spring still instantiates (and seeds) it eagerly during context refresh
 * immediately after {@code EntityManagerFactory} finishes initializing. Once
 * resolved on first cryptographic operation, the target reference is cached in
 * a {@code volatile} field with zero reflection or {@code BeanFactory} overhead.
 */
final class LazyBeanKeyRepository implements KeyRepository {

    private final ObjectProvider<KeyRepository> provider;
    private volatile KeyRepository resolved;

    LazyBeanKeyRepository(ObjectProvider<KeyRepository> provider) {
        this.provider = Objects.requireNonNull(provider, "provider must not be null");
    }

    @Override
    public KeyEntry getPrimaryKey(String alg) {
        return delegate().getPrimaryKey(alg);
    }

    @Override
    public KeyEntry getKey(String kid) {
        return delegate().getKey(kid);
    }

    @Override
    public KeyEntry getKey(String expectedAlg, String kid) {
        return delegate().getKey(expectedAlg, kid);
    }

    private KeyRepository delegate() {
        KeyRepository repo = this.resolved;
        if (repo == null) {
            synchronized (this) {
                repo = this.resolved;
                if (repo == null) {
                    repo = this.provider.getObject();
                    this.resolved = repo;
                }
            }
        }
        return repo;
    }
}
