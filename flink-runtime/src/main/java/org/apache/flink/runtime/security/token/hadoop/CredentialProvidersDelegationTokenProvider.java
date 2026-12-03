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

import org.apache.flink.annotation.Internal;
import org.apache.flink.annotation.VisibleForTesting;
import org.apache.flink.configuration.Configuration;
import org.apache.flink.configuration.DeploymentOptions;
import org.apache.flink.core.security.token.DelegationTokenProvider;
import org.apache.flink.runtime.util.HadoopUtils;

import org.apache.hadoop.security.Credentials;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.hadoop.security.alias.CredentialProvider;
import org.apache.hadoop.security.alias.CredentialProviderFactory;
import org.apache.hadoop.security.token.DelegationTokenIssuer;
import org.apache.hadoop.security.token.Token;
import org.apache.hadoop.security.token.TokenIdentifier;
import org.apache.hadoop.security.token.delegation.AbstractDelegationTokenIdentifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nullable;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.security.PrivilegedExceptionAction;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.apache.flink.runtime.hadoop.HadoopUserUtils.getIssueDate;

/**
 * Delegation token provider for the Hadoop credential providers configured in {@code
 * hadoop.security.credential.provider.path} that issue delegation tokens.
 */
@Internal
public class CredentialProvidersDelegationTokenProvider implements DelegationTokenProvider {

    static final String SERVICE_NAME = "credentialproviders";

    /** Hosts of credential providers whose tokens are obtained with no renewer. */
    static final String RENEWAL_EXCLUDE_CONFIG_KEY =
            "security.kerberos.token.provider.credentialproviders.renewal.exclude";

    /** Renewal interval assumed until the one of the issued tokens is known. */
    static final long UNKNOWN_RENEWAL_INTERVAL = TimeUnit.HOURS.toMillis(1);

    private static final String HADOOP_CREDENTIAL_PROVIDER_PATH =
            CredentialProviderFactory.CREDENTIAL_PROVIDER_PATH;

    private static final String VAULT_RETRY_COUNT = "hadoop.security.credential.vault.retry.count";

    private static final Set<String> KEYSTORE_SCHEMES =
            new HashSet<>(Arrays.asList("jceks", "localjceks", "bcfks", "localbcfks", "user"));

    private static final Logger LOG =
            LoggerFactory.getLogger(CredentialProvidersDelegationTokenProvider.class);

    private Configuration flinkConfiguration;

    private org.apache.hadoop.conf.Configuration hadoopConfiguration;

    private KerberosLoginProvider kerberosLoginProvider;

    /** Renewal interval of the issued tokens, null until learned. */
    private Long tokenRenewalInterval;

    @Override
    public String serviceName() {
        return SERVICE_NAME;
    }

    @Override
    public void init(Configuration configuration) throws Exception {
        flinkConfiguration = configuration;
        try {
            hadoopConfiguration = HadoopUtils.getHadoopConfiguration(configuration);
            kerberosLoginProvider = new KerberosLoginProvider(configuration);
        } catch (NoClassDefFoundError e) {
            LOG.info(
                    "Hadoop is not available (not packaged with this application): {} : \"{}\".",
                    e.getClass().getSimpleName(),
                    e.getMessage());
        }
    }

    @Override
    public boolean delegationTokensRequired() throws Exception {
        if (hadoopConfiguration == null || credentialProviderPaths().isEmpty()) {
            LOG.debug(
                    "Hadoop or token-issuing credential providers are not configured, no delegation"
                            + " tokens will be acquired.");
            return false;
        }
        return HadoopUtils.isKerberosSecurityEnabled(UserGroupInformation.getCurrentUser())
                && kerberosLoginProvider.isLoginPossible(false);
    }

    @Override
    public DelegationTokenProvider.ObtainedDelegationTokens obtainDelegationTokens()
            throws Exception {
        UserGroupInformation freshUGI = kerberosLoginProvider.doLoginAndReturnUGI();
        return freshUGI.doAs(
                (PrivilegedExceptionAction<DelegationTokenProvider.ObtainedDelegationTokens>)
                        this::obtainTokens);
    }

    /** Obtains the tokens as the current user. */
    DelegationTokenProvider.ObtainedDelegationTokens obtainTokens() throws IOException {
        RenewalPartition partition = partitionPaths(tokenServicePaths(), excludedHosts());
        if (!partition.unmatched.isEmpty()) {
            LOG.warn(
                    "{} names hosts {} of no credential provider in {}.",
                    RENEWAL_EXCLUDE_CONFIG_KEY,
                    String.join(", ", partition.unmatched),
                    HADOOP_CREDENTIAL_PROVIDER_PATH);
        }

        Credentials credentials = new Credentials();
        List<IssuedTokens> issued = issueTokens(partition.excluded, "", credentials);
        String renewer = renewableRenewer(partition.renewable);
        if (renewer != null) {
            issued.addAll(issueTokens(partition.renewable, renewer, credentials));
        }
        for (Token<?> token : credentials.getAllTokens()) {
            LOG.info("Got delegation token for {}", token.getService());
        }
        return new DelegationTokenProvider.ObtainedDelegationTokens(
                HadoopDelegationTokenConverter.serialize(credentials),
                validUntil(issued, renewalInterval(issued)));
    }

    @Nullable
    private String renewableRenewer(List<String> renewable) throws IOException {
        if (renewable.isEmpty()) {
            return null;
        }
        if (!isYarn()) {
            return UserGroupInformation.getCurrentUser().getUserName();
        }
        String renewer = hadoopConfiguration.getTrimmed("yarn.resourcemanager.principal", "");
        if (renewer.isEmpty()) {
            LOG.warn(
                    "Not obtaining delegation tokens from credential providers {}: there is no YARN"
                            + " Resource Manager principal to use as renewer.",
                    String.join(", ", renewable));
            return null;
        }
        return renewer;
    }

    private boolean isYarn() {
        return flinkConfiguration
                .get(DeploymentOptions.TARGET, "")
                .toLowerCase(Locale.ROOT)
                .contains("yarn");
    }

    private List<IssuedTokens> issueTokens(
            List<String> paths, String renewer, Credentials credentials) {
        List<IssuedTokens> issued = new ArrayList<>();
        for (String path : paths) {
            Credentials obtained = new Credentials();
            try {
                CredentialProviderFactory.addDelegationTokens(
                        singlePathConfiguration(path), renewer, obtained);
            } catch (Exception | LinkageError e) {
                LOG.warn("Cannot obtain delegation tokens from credential provider {}.", path, e);
            }
            credentials.addAll(obtained);
            if (!obtained.getAllTokens().isEmpty()) {
                issued.add(new IssuedTokens(path, obtained.getAllTokens()));
            }
        }
        return issued;
    }

    /**
     * Asks each token service once however many paths lead to it, so a store that does not answer
     * delays the application by at most its timeouts.
     */
    private List<String> tokenServicePaths() {
        Set<String> services = new HashSet<>();
        List<String> paths = new ArrayList<>();
        for (String path : credentialProviderPaths()) {
            if (services.add(tokenService(path))) {
                paths.add(path);
            }
        }
        return paths;
    }

    /** The token service of a path, or the path itself when it cannot be determined. */
    private String tokenService(String path) {
        try {
            for (CredentialProvider provider :
                    CredentialProviderFactory.getProviders(singlePathConfiguration(path))) {
                if (provider instanceof DelegationTokenIssuer) {
                    String service = ((DelegationTokenIssuer) provider).getCanonicalServiceName();
                    if (service != null) {
                        return service;
                    }
                }
            }
        } catch (Exception | LinkageError e) {
            LOG.debug("Cannot determine the token service of credential provider {}.", path, e);
        }
        return path;
    }

    /** Provider paths other than keystores, which issue no tokens. */
    private List<String> credentialProviderPaths() {
        List<String> paths = new ArrayList<>();
        for (String path :
                hadoopConfiguration.getTrimmedStringCollection(HADOOP_CREDENTIAL_PROVIDER_PATH)) {
            Optional<String> scheme = uri(path).map(URI::getScheme);
            boolean keystore =
                    scheme.isPresent()
                            && KEYSTORE_SCHEMES.contains(scheme.get().toLowerCase(Locale.ROOT));
            if (!keystore) {
                paths.add(path);
            }
        }
        return paths;
    }

    private org.apache.hadoop.conf.Configuration singlePathConfiguration(String path) {
        org.apache.hadoop.conf.Configuration conf =
                new org.apache.hadoop.conf.Configuration(hadoopConfiguration);
        conf.set(HADOOP_CREDENTIAL_PROVIDER_PATH, path);
        conf.setInt(VAULT_RETRY_COUNT, 0);
        return conf;
    }

    private List<String> excludedHosts() {
        List<String> hosts = new ArrayList<>();
        String entries = flinkConfiguration.getString(RENEWAL_EXCLUDE_CONFIG_KEY, null);
        if (entries != null) {
            for (String entry : entries.split("[;,]")) {
                entryHost(entry.trim()).ifPresent(hosts::add);
            }
        }
        return hosts;
    }

    /** Splits the paths by whether their host is excluded from token renewal. */
    @VisibleForTesting
    static RenewalPartition partitionPaths(
            Collection<String> paths, Collection<String> excludedHosts) {
        RenewalPartition partition = new RenewalPartition();
        Set<String> providerHosts = new HashSet<>();
        for (String path : paths) {
            Optional<String> host = providerHost(path);
            host.ifPresent(providerHosts::add);
            if (host.isPresent() && excludedHosts.contains(host.get())) {
                partition.excluded.add(path);
            } else {
                partition.renewable.add(path);
            }
        }
        partition.unmatched.addAll(excludedHosts);
        partition.unmatched.removeAll(providerHosts);
        return partition;
    }

    /** Credential provider paths by renewer of their tokens, and excluded hosts naming no path. */
    static final class RenewalPartition {

        /** Paths whose tokens are obtained with no renewer. */
        final List<String> excluded = new ArrayList<>();

        /** Paths whose tokens name a renewer. */
        final List<String> renewable = new ArrayList<>();

        /** Excluded hosts that name no credential provider. */
        final Set<String> unmatched = new LinkedHashSet<>();
    }

    /** The renewal interval of the issued tokens, learned from probe tokens once. */
    private long renewalInterval(List<IssuedTokens> issued) throws IOException {
        if (issued.isEmpty()) {
            return 0;
        }
        if (tokenRenewalInterval == null) {
            tokenRenewalInterval = probeRenewalInterval(issued);
            if (tokenRenewalInterval == null) {
                LOG.warn(
                        "Cannot learn the renewal interval of the tokens of credential providers"
                                + " {}: obtaining new tokens every {} ms.",
                        pathsOf(issued),
                        UNKNOWN_RENEWAL_INTERVAL);
                return UNKNOWN_RENEWAL_INTERVAL;
            }
        }
        return tokenRenewalInterval;
    }

    /** Issues a token per path as the current user, renews and cancels it to learn the interval. */
    @Nullable
    private Long probeRenewalInterval(List<IssuedTokens> issued) throws IOException {
        List<IssuedTokens> probes =
                issueTokens(
                        pathsOf(issued),
                        UserGroupInformation.getCurrentUser().getUserName(),
                        new Credentials());
        Long interval = null;
        for (IssuedTokens tokens : probes) {
            for (Token<?> token : tokens.getTokens()) {
                try {
                    Optional<Long> issueDate = issueDate(token);
                    if (issueDate.isPresent()) {
                        long tokenInterval = token.renew(hadoopConfiguration) - issueDate.get();
                        if (tokenInterval > 0) {
                            interval =
                                    interval == null
                                            ? tokenInterval
                                            : Math.min(interval, tokenInterval);
                        } else {
                            LOG.debug(
                                    "Renewing {} returned a date before its issue date.",
                                    token.getService());
                        }
                    }
                } catch (Exception e) {
                    LOG.debug(
                            "Cannot renew {} to learn its renewal interval.",
                            token.getService(),
                            e);
                } finally {
                    cancel(token);
                }
            }
        }
        return interval;
    }

    private void cancel(Token<?> token) {
        try {
            token.cancel(hadoopConfiguration);
        } catch (Exception | LinkageError e) {
            LOG.debug("Cannot cancel {}.", token.getService(), e);
        }
    }

    private static Optional<Long> validUntil(List<IssuedTokens> issued, long interval) {
        Optional<Long> issueDate = Optional.empty();
        for (IssuedTokens tokens : issued) {
            for (Token<?> token : tokens.getTokens()) {
                Optional<Long> tokenIssueDate = issueDate(token);
                if (tokenIssueDate.isPresent()) {
                    issueDate =
                            issueDate.isPresent()
                                    ? Optional.of(Math.min(issueDate.get(), tokenIssueDate.get()))
                                    : tokenIssueDate;
                }
            }
        }
        return issueDate.map(date -> date + interval);
    }

    /** Issue date of a token with a Hadoop delegation token identifier. */
    private static Optional<Long> issueDate(Token<?> token) {
        try {
            TokenIdentifier identifier = token.decodeIdentifier();
            if (identifier instanceof AbstractDelegationTokenIdentifier) {
                return Optional.of(
                        getIssueDate(
                                Clock.systemDefaultZone(),
                                token.getKind().toString(),
                                (AbstractDelegationTokenIdentifier) identifier));
            }
        } catch (IOException e) {
            LOG.debug("Cannot decode the identifier of {}.", token.getService(), e);
        }
        return Optional.empty();
    }

    private static List<String> pathsOf(List<IssuedTokens> issued) {
        return issued.stream().map(IssuedTokens::getPath).collect(Collectors.toList());
    }

    /** One path that issued tokens, with its tokens. */
    private static final class IssuedTokens {

        private final String path;

        private final List<Token<?>> tokens;

        IssuedTokens(String path, Collection<? extends Token<?>> tokens) {
            this.path = path;
            this.tokens = new ArrayList<>(tokens);
        }

        String getPath() {
            return path;
        }

        List<Token<?>> getTokens() {
            return tokens;
        }
    }

    private static Optional<String> providerHost(String path) {
        return uri(path)
                .map(URI::getRawAuthority)
                .flatMap(CredentialProvidersDelegationTokenProvider::host);
    }

    /** Host of an entry given as a provider URI, protocol@host:port, host:port or a host name. */
    private static Optional<String> entryHost(String entry) {
        return host(uri(entry).map(URI::getRawAuthority).orElse(entry.split("/", -1)[0]));
    }

    private static Optional<String> host(String authority) {
        String hostPort = authority.substring(authority.lastIndexOf('@') + 1);
        String host =
                hostPort.startsWith("[")
                        ? hostPort.substring(0, hostPort.indexOf(']') + 1)
                        : hostPort.split(":", -1)[0];
        return host.isEmpty() ? Optional.empty() : Optional.of(host.toLowerCase(Locale.ROOT));
    }

    private static Optional<URI> uri(String path) {
        try {
            return Optional.of(new URI(path));
        } catch (URISyntaxException e) {
            return Optional.empty();
        }
    }
}
