package dev.narada.connectors;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

class SsrfSafeHttpClientTest {
    private final SsrfSafeHttpClient client = new SsrfSafeHttpClient();

    @Test
    void blocksPrivateLoopbackLinkLocalUlaAndCgnatAddresses() throws Exception {
        String[] blocked = {
            "127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.0.1", "192.168.1.1",
            "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fd00::1", "fd00:ec2::254", "::ffff:169.254.169.254"
        };
        for (String ip : blocked) {
            InetAddress addr = InetAddress.getByName(ip);
            assertThat(SsrfSafeHttpClient.isBlockedAddress(addr, false))
                    .as("Expected blocked IP: %s", ip)
                    .isTrue();
        }
        assertThat(SsrfSafeHttpClient.isBlockedAddress(InetAddress.getByName("169.254.169.254"), true)).isTrue();
        assertThat(SsrfSafeHttpClient.isBlockedAddress(InetAddress.getByName("93.184.216.34"), false)).isFalse();
    }

    @Test
    void blocksObfuscatedDecimalHexAndOctalPrivateLiteralsAndNat64() {
        String[] obfuscatedUrls = {
            "http://2130706433:8080/",
            "http://2852039166/latest/meta-data/",
            "http://0x7f000001:8080/",
            "http://0177.0.0.1:8080/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[2002:7f00:0001::]/"
        };
        for (String url : obfuscatedUrls) {
            assertThatThrownBy(() -> client.fetch(url, false, false, 1024))
                    .as("Expected obfuscated SSRF target blocked: %s", url)
                    .isInstanceOfAny(UnknownHostException.class, IllegalArgumentException.class);
        }
    }

    @Test
    void rejectsInvalidSchemesCredentialsAndFragments() {
        assertThatIllegalArgumentException().isThrownBy(() -> SsrfSafeHttpClient.validateUri("file:///etc/passwd"));
        assertThatIllegalArgumentException().isThrownBy(() -> SsrfSafeHttpClient.validateUri("http://user:pass@example.com/"));
        assertThatIllegalArgumentException().isThrownBy(() -> SsrfSafeHttpClient.validateUri("http://example.com/#frag"));
    }

    @Test
    void blocksDnsRebindingAndMultiRecordPoisoningAtConnectTime() {
        AtomicInteger calls = new AtomicInteger();
        SsrfSafeHttpClient.HostResolver rebindingResolver = host -> {
            if (calls.incrementAndGet() == 1) {
                return new InetAddress[] { InetAddress.getByAddress(host, new byte[] { 93, (byte) 184, (byte) 216, 34 }) };
            }
            return new InetAddress[] { InetAddress.getByAddress(host, new byte[] { 127, 0, 0, 1 }) };
        };
        // First call with unreachable port or second call rebinding to 127.0.0.1: ensure 2nd call throws UnknownHostException
        assertThatThrownBy(() -> client.fetch("http://rebind.test:1/", false, false, 1024,
                host -> new InetAddress[] {
                    InetAddress.getByAddress(host, new byte[] { 93, (byte) 184, (byte) 216, 34 }),
                    InetAddress.getByAddress(host, new byte[] { (byte) 169, (byte) 254, (byte) 169, (byte) 254 })
                }))
                .isInstanceOf(UnknownHostException.class);

        // Simulate rebinding on second lookup
        assertThatNoException().isThrownBy(() -> rebindingResolver.resolve("rebind.test"));
        assertThatThrownBy(() -> client.fetch("http://rebind.test:80/", false, false, 1024, rebindingResolver))
                .isInstanceOf(UnknownHostException.class);
    }

    @Test
    void disablesRedirectsAndEnforcesByteLimitOnApprovedLocalTarget() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/redirect", ex -> {
            ex.getResponseHeaders().add("Location", "http://169.254.169.254/latest/meta-data/");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/big", ex -> {
            byte[] payload = "A".repeat(2048).getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, payload.length);
            ex.getResponseBody().write(payload);
            ex.close();
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            var redirectRes = client.fetch("http://127.0.0.1:" + port + "/redirect", false, true, 1024);
            assertThat(redirectRes.statusCode()).isEqualTo(302);

            var boundedRes = client.fetch("http://127.0.0.1:" + port + "/big", false, true, 512);
            assertThat(boundedRes.statusCode()).isEqualTo(200);
            assertThat(boundedRes.body().length()).isEqualTo(512);
        } finally {
            server.stop(0);
        }
    }
}
