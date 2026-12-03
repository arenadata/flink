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

import org.apache.flink.configuration.Configuration;

import org.apache.hadoop.io.Text;
import org.apache.hadoop.minikdc.MiniKdc;
import org.apache.hadoop.security.Credentials;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.hadoop.security.token.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.apache.flink.configuration.SecurityOptions.KERBEROS_LOGIN_KEYTAB;
import static org.apache.flink.configuration.SecurityOptions.KERBEROS_LOGIN_PRINCIPAL;
import static org.apache.hadoop.fs.CommonConfigurationKeysPublic.HADOOP_SECURITY_AUTHENTICATION;
import static org.apache.hadoop.security.alias.CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test for {@link CredentialProvidersDelegationTokenProvider} with a Kerberos login.
 *
 * <p>This class is an ITCase because {@link MiniKdc} changes the Kerberos configuration of the JVM.
 */
class CredentialProvidersDelegationTokenProviderITCase {

    private static final String PROVIDER_PATH = "flink.hadoop." + CREDENTIAL_PROVIDER_PATH;

    @Test
    void testTokensAreObtainedWithTheKerberosLogin(@TempDir Path tmpDir) throws Exception {
        MiniKdc kdc = new MiniKdc(MiniKdc.createConf(), tmpDir.toFile());
        kdc.start();
        try {
            File keytab = new File(tmpDir.toFile(), "service.keytab");
            kdc.createPrincipal(keytab, "service");
            String principal = "service@" + kdc.getRealm();
            org.apache.hadoop.conf.Configuration hadoopConf =
                    new org.apache.hadoop.conf.Configuration(false);
            hadoopConf.set(HADOOP_SECURITY_AUTHENTICATION, "kerberos");
            UserGroupInformation.setConfiguration(hadoopConf);
            UserGroupInformation.loginUserFromKeytab(principal, keytab.getAbsolutePath());

            Configuration configuration = new Configuration();
            configuration.set(KERBEROS_LOGIN_PRINCIPAL, principal);
            configuration.set(KERBEROS_LOGIN_KEYTAB, keytab.getAbsolutePath());

            configuration.setString(PROVIDER_PATH, "dtissuer://vault-a/");
            CredentialProvidersDelegationTokenProvider provider = provider(configuration);
            assertTrue(provider.delegationTokensRequired());

            configuration.setString(
                    PROVIDER_PATH,
                    "jceks://file/tmp/creds.jceks,localjceks://file/tmp/local.jceks,user:///");
            assertFalse(provider(configuration).delegationTokensRequired());

            configuration.setString(PROVIDER_PATH, "");
            assertFalse(provider(configuration).delegationTokensRequired());

            configuration.setString(PROVIDER_PATH, "dtissuer://vault-a/");
            provider = provider(configuration);
            TokenIssuingCredentialProvider.reset();
            Credentials credentials =
                    HadoopDelegationTokenConverter.deserialize(
                            provider.obtainDelegationTokens().getTokens());

            assertEquals(principal, renewerOf(credentials, "dtissuer://vault-a/"));
            assertEquals(2, TokenIssuingCredentialProvider.CALLERS.size());
            for (UserGroupInformation caller : TokenIssuingCredentialProvider.CALLERS) {
                assertTrue(caller.hasKerberosCredentials());
            }
        } finally {
            kdc.stop();
            UserGroupInformation.reset();
        }
    }

    private static CredentialProvidersDelegationTokenProvider provider(Configuration configuration)
            throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                new CredentialProvidersDelegationTokenProvider();
        provider.init(configuration);
        return provider;
    }

    private static String renewerOf(Credentials credentials, String service) {
        Token<?> token = credentials.getToken(new Text(service));
        assertNotNull(token, "No token for " + service);
        return new String(token.getPassword(), StandardCharsets.UTF_8);
    }
}
