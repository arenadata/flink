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
import org.apache.flink.configuration.DeploymentOptions;
import org.apache.flink.core.security.token.DelegationTokenProvider.ObtainedDelegationTokens;

import org.apache.hadoop.io.Text;
import org.apache.hadoop.security.Credentials;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.hadoop.security.token.Token;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.apache.hadoop.security.alias.CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Test for {@link CredentialProvidersDelegationTokenProvider}. */
class CredentialProvidersDelegationTokenProviderTest {

    private static final String RM_PRINCIPAL = "rm/rm.example.com@EXAMPLE.COM";

    private static final String VAULT_RETRY_COUNT = "hadoop.security.credential.vault.retry.count";

    @BeforeEach
    void resetProvider() {
        TokenIssuingCredentialProvider.reset();
    }

    @Test
    void testTokensAreNotRequiredWithoutKerberos() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://vault-a/", null));

        assertFalse(provider.delegationTokensRequired());
    }

    @Test
    void testObtainTokensFromProvidersThatIssueThem() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("user:///,dtissuer://vault-a/", null));
        ObtainedDelegationTokens obtained = provider.obtainTokens();
        Credentials credentials = HadoopDelegationTokenConverter.deserialize(obtained.getTokens());

        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtissuer://vault-a/"));
        assertEquals(1, credentials.numberOfTokens());
        assertEquals(Optional.of(renewalDate()), obtained.getValidUntil());
    }

    @Test
    void testUseCurrentUserAsRenewerOutsideYarn() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(flinkConfiguration("dtissuer://vault-a/", "local", null));
        Credentials credentials = obtain(provider);

        assertEquals(
                UserGroupInformation.getCurrentUser().getUserName(),
                renewerOf(credentials, "dtissuer://vault-a/"));
    }

    @Test
    void testObtainTokensWithNoRenewerFromExcludedProviders() throws Exception {
        String paths =
                "dtissuer://vault-a/,dtissuer://vault-b/,dtissuer://vault-c/"
                        + ",dtissuer://vault-d/,dtissuer://vault-e/,dtissuer://vault_f/";
        String excluded = "dtissuer://vault-b/;VAULT-C;https@vault-d:8200;vault-e:8200;vault_f";
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration(paths, excluded));
        Credentials credentials = obtain(provider);

        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtissuer://vault-a/"));
        for (String path :
                Arrays.asList(
                        "dtissuer://vault-b/",
                        "dtissuer://vault-c/",
                        "dtissuer://vault-d/",
                        "dtissuer://vault-e/",
                        "dtissuer://vault_f/")) {
            assertEquals("", renewerOf(credentials, path), path);
        }
    }

    @Test
    void testExcludeEntriesThatNameNoProviderAreReported() {
        CredentialProvidersDelegationTokenProvider.RenewalPartition partition =
                CredentialProvidersDelegationTokenProvider.partitionPaths(
                        Collections.singletonList("dtissuer://vault-a/"),
                        Arrays.asList("vault-a", "vault-x"));

        assertEquals(Collections.singletonList("dtissuer://vault-a/"), partition.excluded);
        assertEquals(Collections.emptyList(), partition.renewable);
        assertEquals(new HashSet<>(Arrays.asList("vault-x")), partition.unmatched);
    }

    @Test
    void testSkipRenewableProvidersWhenYarnHasNoPrincipal() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(
                        flinkConfiguration(
                                "dtissuer://vault-a/,dtissuer://vault-b/",
                                "yarn-application",
                                "vault-b"));
        Credentials credentials = obtain(provider);

        assertNull(credentials.getToken(new Text("dtissuer://vault-a/")));
        assertEquals("", renewerOf(credentials, "dtissuer://vault-b/"));
        assertEquals(1, credentials.numberOfTokens());
    }

    @Test
    void testUnreachableProviderDoesNotPreventTokensOfOthers() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://unreachable/,dtissuer://vault-a/", null));
        Credentials credentials = obtain(provider);

        assertEquals(
                Arrays.asList(
                        "dtissuer://unreachable/", "dtissuer://vault-a/", "dtissuer://vault-a/"),
                list(TokenIssuingCredentialProvider.REQUESTED));
        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtissuer://vault-a/"));
        assertEquals(1, credentials.numberOfTokens());
    }

    @Test
    void testObtainTokenFromEveryTokenServiceOfAStore() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://vault-a/a,dtissuer://vault-a/b", null));
        Credentials credentials = obtain(provider);

        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtissuer://vault-a/a"));
        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtissuer://vault-a/b"));
        assertEquals(2, credentials.numberOfTokens());
    }

    @Test
    void testAskEachTokenServiceOnceWithoutRetries() throws Exception {
        String paths =
                "dtstore://unreachable/a,dtstore://unreachable/b"
                        + ",dtstore://vault-a/a,dtstore://vault-a/b";
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration(paths, null));
        Credentials credentials = obtain(provider);

        assertEquals(
                Arrays.asList(
                        "dtstore://unreachable/a", "dtstore://vault-a/a", "dtstore://vault-a/a"),
                list(TokenIssuingCredentialProvider.REQUESTED));
        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtstore://vault-a"));
        assertEquals(1, credentials.numberOfTokens());
        for (org.apache.hadoop.conf.Configuration conf : TokenIssuingCredentialProvider.CONFS) {
            assertEquals("0", conf.get(VAULT_RETRY_COUNT));
            assertEquals(1, conf.getStringCollection(CREDENTIAL_PROVIDER_PATH).size());
        }
    }

    @Test
    void testProviderWithMissingHadoopApiDoesNotPreventTokensOfOthers() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(
                        yarnConfiguration(
                                "dtissuer://vault-a/,dtissuer://linkage/,dtissuer://vault-b/",
                                null));
        Credentials credentials = obtain(provider);

        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtissuer://vault-a/"));
        assertEquals(RM_PRINCIPAL, renewerOf(credentials, "dtissuer://vault-b/"));
        assertEquals(2, credentials.numberOfTokens());
    }

    @Test
    void testValidUntilFollowsTheLearnedRenewalInterval() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://vault-a/", null));
        ObtainedDelegationTokens obtained = provider.obtainTokens();

        assertEquals(Optional.of(renewalDate()), obtained.getValidUntil());
        assertEquals(
                Collections.singletonList("dtissuer://vault-a/"),
                list(TokenIssuingCredentialProvider.RENEWED));
        assertEquals(
                Collections.singletonList("dtissuer://vault-a/"),
                list(TokenIssuingCredentialProvider.CANCELLED));
        assertEquals(2, TokenIssuingCredentialProvider.CALLERS.size());
    }

    @Test
    void testLearnRenewalIntervalFromProvidersThatIssuedTokensOnly() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://unreachable/,dtissuer://vault-a/", null));

        obtain(provider);

        assertEquals(
                Arrays.asList(
                        "dtissuer://unreachable/", "dtissuer://vault-a/", "dtissuer://vault-a/"),
                list(TokenIssuingCredentialProvider.REQUESTED));
    }

    @Test
    void testFallbackIntervalUntilTheRenewalIntervalIsKnown() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://vault-a/", null));
        TokenIssuingCredentialProvider.renewalRefusedFor = "dtissuer://vault-a/";
        try {
            assertEquals(
                    Optional.of(
                            TokenIssuingCredentialProvider.ISSUE_DATE + TimeUnit.HOURS.toMillis(1)),
                    provider.obtainTokens().getValidUntil());
            assertEquals(
                    Collections.singletonList("dtissuer://vault-a/"),
                    list(TokenIssuingCredentialProvider.CANCELLED));
        } finally {
            TokenIssuingCredentialProvider.renewalRefusedFor = null;
        }

        assertEquals(Optional.of(renewalDate()), provider.obtainTokens().getValidUntil());
    }

    @Test
    void testNoTokensWhenNoProviderIssuedOne() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://unreachable/", null));

        ObtainedDelegationTokens obtained = provider.obtainTokens();

        assertEquals(Optional.empty(), obtained.getValidUntil());
        assertEquals(
                0,
                HadoopDelegationTokenConverter.deserialize(obtained.getTokens()).numberOfTokens());
    }

    @Test
    void testFallbackIntervalWhenRenewedTokensExpireBeforeTheyWereIssued() throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                provider(yarnConfiguration("dtissuer://vault-a/", null));
        TokenIssuingCredentialProvider.renewedFor = -1;

        assertEquals(
                Optional.of(TokenIssuingCredentialProvider.ISSUE_DATE + TimeUnit.HOURS.toMillis(1)),
                provider.obtainTokens().getValidUntil());
        assertEquals(
                Collections.singletonList("dtissuer://vault-a/"),
                list(TokenIssuingCredentialProvider.CANCELLED));
    }

    private static Configuration yarnConfiguration(String providerPath, String renewalExclude) {
        Configuration configuration =
                flinkConfiguration(providerPath, "yarn-application", renewalExclude);
        configuration.setString("flink.hadoop.yarn.resourcemanager.principal", RM_PRINCIPAL);
        return configuration;
    }

    private static Configuration flinkConfiguration(
            String providerPath, String target, String renewalExclude) {
        Configuration configuration = new Configuration();
        configuration.setString("flink.hadoop." + CREDENTIAL_PROVIDER_PATH, providerPath);
        configuration.set(DeploymentOptions.TARGET, target);
        if (renewalExclude != null) {
            configuration.setString(
                    CredentialProvidersDelegationTokenProvider.RENEWAL_EXCLUDE_CONFIG_KEY,
                    renewalExclude);
        }
        return configuration;
    }

    private static CredentialProvidersDelegationTokenProvider provider(Configuration configuration)
            throws Exception {
        CredentialProvidersDelegationTokenProvider provider =
                new CredentialProvidersDelegationTokenProvider();
        provider.init(configuration);
        return provider;
    }

    private static Credentials obtain(CredentialProvidersDelegationTokenProvider provider)
            throws Exception {
        return HadoopDelegationTokenConverter.deserialize(provider.obtainTokens().getTokens());
    }

    private static String renewerOf(Credentials credentials, String service) {
        Token<?> token = credentials.getToken(new Text(service));
        assertNotNull(token, "No token for " + service);
        return new String(token.getPassword(), StandardCharsets.UTF_8);
    }

    private static long renewalDate() {
        return TokenIssuingCredentialProvider.ISSUE_DATE
                + TokenIssuingCredentialProvider.RENEW_INTERVAL;
    }

    private static List<String> list(Collection<String> values) {
        return new ArrayList<>(values);
    }
}
