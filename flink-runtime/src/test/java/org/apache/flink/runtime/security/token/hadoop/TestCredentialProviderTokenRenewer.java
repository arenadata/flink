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
import org.apache.hadoop.security.token.Token;
import org.apache.hadoop.security.token.TokenRenewer;

import java.io.IOException;

/**
 * Renews and cancels the tokens issued by {@link TokenIssuingCredentialProvider}, recording each
 * call.
 */
public class TestCredentialProviderTokenRenewer extends TokenRenewer {

    @Override
    public boolean handleKind(Text kind) {
        return TestCredentialProviderTokenIdentifier.KIND.equals(kind);
    }

    @Override
    public boolean isManaged(Token<?> token) {
        return true;
    }

    @Override
    public long renew(Token<?> token, Configuration conf) throws IOException {
        TokenIssuingCredentialProvider.RENEWED.add(token.getService().toString());
        if (token.getService()
                .toString()
                .equals(TokenIssuingCredentialProvider.renewalRefusedFor)) {
            throw new IOException("Renewal refused for " + token.getService());
        }
        return TokenIssuingCredentialProvider.ISSUE_DATE
                + TokenIssuingCredentialProvider.renewedFor;
    }

    @Override
    public void cancel(Token<?> token, Configuration conf) {
        TokenIssuingCredentialProvider.CANCELLED.add(token.getService().toString());
    }
}
