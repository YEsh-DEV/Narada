package dev.narada.connectors;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

class ConnectorDestinationPolicyTest {

    @Test
    void rejectsWildcardsInInstallationAllowlist() {
        assertThatThrownBy(() -> new ConnectorDestinationPolicy("*"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ConnectorDestinationPolicy("http://*:9090"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void permitsApprovedPrivateTargetAndRejectsUnapprovedPrivateAndImds() throws Exception {
        ConnectorDestinationPolicy policy = new ConnectorDestinationPolicy(
                "http://prometheus:9090,http://127.0.0.1:8090");

        // Approved origin with private IP passes
        policy.verifyDestination(
                "http://prometheus:9090/api/v1/query",
                true,
                host -> new InetAddress[] {InetAddress.getByName("10.0.0.5")});

        // Different port or host on private IP is denied even when allowPrivateNetwork=true
        assertThatThrownBy(() -> policy.verifyDestination(
                        "http://prometheus:9091/api/v1/query",
                        true,
                        host -> new InetAddress[] {InetAddress.getByName("10.0.0.5")}))
                .isInstanceOf(SecurityException.class);

        assertThatThrownBy(() -> policy.verifyDestination(
                        "http://internal-admin.local:8080/health",
                        true,
                        host -> new InetAddress[] {InetAddress.getByName("127.0.0.1")}))
                .isInstanceOf(SecurityException.class);

        // Unapproved IPv6 ULA, loopback, and IPv4-mapped IPv6 are denied even with allowPrivateNetwork=true
        for (String v6UrlAndIp : new String[] {"fd12:3456::1", "fc00::1", "::1"}) {
            assertThatThrownBy(() -> policy.verifyDestination(
                            "http://[" + v6UrlAndIp + "]:9090/api/v1/query",
                            true,
                            host -> new InetAddress[] {InetAddress.getByName(v6UrlAndIp)}))
                    .as("Expected IPv6 private rejection for %s", v6UrlAndIp)
                    .isInstanceOf(SecurityException.class);
        }
        assertThatThrownBy(() -> policy.verifyDestination(
                        "http://mapped-v4.local:9090/api/v1/query",
                        true,
                        host -> new InetAddress[] {InetAddress.getByName("::ffff:127.0.0.1")}))
                .isInstanceOf(SecurityException.class);

        // IMDS is unconditionally blocked regardless of allowlist or opt-in
        ConnectorDestinationPolicy imdsPolicy = new ConnectorDestinationPolicy("http://169.254.169.254");
        assertThatThrownBy(() -> imdsPolicy.verifyDestination(
                        "http://169.254.169.254/latest/meta-data/",
                        true,
                        host -> new InetAddress[] {InetAddress.getByName("169.254.169.254")}))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void enforcesConnectTimePolicyAndDisablesRedirectsInHttpClient() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger imdsHits = new AtomicInteger(0);
        server.createContext("/redirect-imds", ex -> {
            ex.getResponseHeaders().add("Location", "http://169.254.169.254/latest/meta-data/");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/ok", ex -> {
            byte[] body = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            SsrfSafeHttpClient client = new SsrfSafeHttpClient();
            ConnectorDestinationPolicy approvedOnlyOtherPort = new ConnectorDestinationPolicy("http://127.0.0.1:9999");

            // DNS rebinding / unapproved private target rejected at connect time
            assertThatThrownBy(() -> client.fetch(
                            "http://rebind.local:" + port + "/ok",
                            false,
                            true,
                            1024,
                            host -> new InetAddress[] {InetAddress.getByName("127.0.0.1")},
                            approvedOnlyOtherPort))
                    .isInstanceOf(UnknownHostException.class);

            ConnectorDestinationPolicy allowThisServer = new ConnectorDestinationPolicy("http://127.0.0.1:" + port);
            SsrfSafeHttpClient.HttpResult okRes = client.fetch(
                    "http://127.0.0.1:" + port + "/ok",
                    false,
                    true,
                    1024,
                    InetAddress::getAllByName,
                    allowThisServer);
            assertThat(okRes.statusCode()).isEqualTo(200);

            // Redirect response is returned directly without following to IMDS
            SsrfSafeHttpClient.HttpResult redir = client.fetch(
                    "http://127.0.0.1:" + port + "/redirect-imds",
                    false,
                    true,
                    1024,
                    InetAddress::getAllByName,
                    allowThisServer);
            assertThat(redir.statusCode()).isEqualTo(302);
            assertThat(imdsHits.get()).isZero();
        } finally {
            server.stop(0);
        }
    }
}
