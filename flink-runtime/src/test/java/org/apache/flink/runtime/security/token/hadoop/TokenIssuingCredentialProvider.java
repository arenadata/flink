/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.flink.runtime.security.token.hadoop;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.io.Text;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.hadoop.security.alias.CredentialProvider;
import org.apache.hadoop.security.alias.CredentialProvider.CredentialEntry;
import org.apache.hadoop.security.token.DelegationTokenIssuer;
import org.apache.hadoop.security.token.Token;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;

/** Credential provider that issues delegation tokens and records every request. */
class TokenIssuingCredentialProvider extends CredentialProvider implements DelegationTokenIssuer {

    static final long ISSUE_DATE = 1_000_000L;

    static final long RENEW_INTERVAL = TimeUnit.DAYS.toMillis(1);

    static final ConcurrentLinkedQueue<UserGroupInformation> CALLERS =
            new ConcurrentLinkedQueue<>();

    static final ConcurrentLinkedQueue<String> REQUESTED = new ConcurrentLinkedQueue<>();

    static final ConcurrentLinkedQueue<Configuration> CONFS = new ConcurrentLinkedQueue<>();

    static final ConcurrentLinkedQueue<String> RENEWED = new ConcurrentLinkedQueue<>();

    static final ConcurrentLinkedQueue<String> CANCELLED = new ConcurrentLinkedQueue<>();

    /** Service whose token cannot be renewed; null when every renewal succeeds. */
    static volatile String renewalRefusedFor;

    /** How long a renewed token is valid; negative to expire it before it was issued. */
    static volatile long renewedFor = RENEW_INTERVAL;

    static void reset() {
        CALLERS.clear();
        REQUESTED.clear();
        CONFS.clear();
        RENEWED.clear();
        CANCELLED.clear();
        renewalRefusedFor = null;
        renewedFor = RENEW_INTERVAL;
    }

    private final URI uri;

    private final Configuration conf;

    private final String service;

    TokenIssuingCredentialProvider(URI uri, Configuration conf, String service) {
        this.uri = uri;
        this.conf = conf;
        this.service = service;
    }

    @Override
    public String getCanonicalServiceName() {
        return service;
    }

    @Override
    public Token<?> getDelegationToken(String renewer) throws IOException {
        UserGroupInformation caller = UserGroupInformation.getCurrentUser();
        CALLERS.add(caller);
        REQUESTED.add(uri.toString());
        CONFS.add(conf);
        switch (uri.getAuthority()) {
            case "unreachable":
                throw new IOException("Connection refused: " + uri);
            case "linkage":
                throw new NoSuchMethodError("addDelegationTokens");
            default:
                break;
        }
        TestCredentialProviderTokenIdentifier identifier =
                new TestCredentialProviderTokenIdentifier(caller.getUserName());
        identifier.setIssueDate(ISSUE_DATE);
        return new Token<>(
                identifier.getBytes(),
                renewer.getBytes(StandardCharsets.UTF_8),
                TestCredentialProviderTokenIdentifier.KIND,
                new Text(service));
    }

    @Override
    public void flush() {}

    @Override
    public CredentialEntry getCredentialEntry(String alias) {
        return null;
    }

    @Override
    public List<String> getAliases() {
        return Collections.emptyList();
    }

    @Override
    public CredentialEntry createCredentialEntry(String name, char[] credential) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void deleteCredentialEntry(String name) {
        throw new UnsupportedOperationException();
    }
}
