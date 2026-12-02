package dev.narada.connectors;

import java.io.IOException;
import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.classic.methods.HttpHead;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.springframework.stereotype.Component;

/** SSRF-safe HTTP client using Apache HttpClient 5 connect-time DnsResolver pinning and disabled redirects. */
@Component
public class SsrfSafeHttpClient {
    @FunctionalInterface
    public interface HostResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    public record HttpResult(int statusCode, String body, long durationMs) {}

    private static final int DEFAULT_TIMEOUT_MS = 4000;
    private static final int DEFAULT_MAX_BYTES = 65_536;

    public HttpResult fetch(String rawUrl, boolean headOnly, boolean allowPrivateNetwork, int maxBytes) throws IOException {
        return fetch(rawUrl, headOnly, allowPrivateNetwork, maxBytes, InetAddress::getAllByName, null);
    }

    public HttpResult fetch(
            String rawUrl,
            boolean headOnly,
            boolean allowPrivateNetwork,
            int maxBytes,
            HostResolver baseResolver) throws IOException {
        return fetch(rawUrl, headOnly, allowPrivateNetwork, maxBytes, baseResolver, null);
    }

    public HttpResult fetch(
            String rawUrl,
            boolean headOnly,
            boolean allowPrivateNetwork,
            int maxBytes,
            HostResolver baseResolver,
            ConnectorDestinationPolicy destinationPolicy) throws IOException {
        URI uri = validateUri(rawUrl);
        int cap = Math.clamp(maxBytes <= 0 ? DEFAULT_MAX_BYTES : maxBytes, 256, 262_144);

        DnsResolver validatingResolver = new SystemDefaultDnsResolver() {
            @Override
            public InetAddress[] resolve(String host) throws UnknownHostException {
                InetAddress[] addresses = baseResolver.resolve(host);
                if (addresses == null || addresses.length == 0) {
                    throw new UnknownHostException("No IP addresses resolved for host");
                }
                for (InetAddress address : addresses) {
                    if (isBlockedAddress(address, allowPrivateNetwork)) {
                        throw new UnknownHostException("Blocked destination IP class");
                    }
                }
                if (destinationPolicy != null) {
                    try {
                        destinationPolicy.verifyResolvedAddresses(uri, allowPrivateNetwork, addresses);
                    } catch (RuntimeException ex) {
                        throw new UnknownHostException(ex.getMessage());
                    }
                }
                return addresses;
            }
        };

        var connManager = PoolingHttpClientConnectionManagerBuilder.create()
                .setDnsResolver(validatingResolver)
                .setDefaultSocketConfig(org.apache.hc.core5.http.io.SocketConfig.custom()
                        .setSoTimeout(Timeout.ofMilliseconds(DEFAULT_TIMEOUT_MS))
                        .build())
                .setDefaultConnectionConfig(ConnectionConfig.custom()
                        .setConnectTimeout(Timeout.ofMilliseconds(DEFAULT_TIMEOUT_MS))
                        .setTimeToLive(TimeValue.ofSeconds(10))
                        .build())
                .build();

        RequestConfig config = RequestConfig.custom()
                .setConnectionRequestTimeout(Timeout.ofMilliseconds(DEFAULT_TIMEOUT_MS))
                .setResponseTimeout(Timeout.ofMilliseconds(DEFAULT_TIMEOUT_MS))
                .setRedirectsEnabled(false)
                .setCircularRedirectsAllowed(false)
                .build();

        long started = System.nanoTime();
        try (connManager;
             CloseableHttpClient client = HttpClients.custom()
                     .setConnectionManager(connManager)
                     .setDefaultRequestConfig(config)
                     .disableRedirectHandling()
                     .build()) {
            HttpUriRequestBase request = headOnly ? new HttpHead(uri) : new HttpGet(uri);
            return client.execute(request, response -> {
                byte[] bodyBytes = new byte[0];
                if (!headOnly && response.getEntity() != null) {
                    try (InputStream stream = response.getEntity().getContent()) {
                        bodyBytes = readBounded(stream, cap);
                    }
                }
                long elapsedMs = Math.max(0L, (System.nanoTime() - started) / 1_000_000L);
                return new HttpResult(response.getCode(), new String(bodyBytes, StandardCharsets.UTF_8), elapsedMs);
            });
        }
    }

    public static URI validateUri(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank() || rawUrl.length() > 512) {
            throw new IllegalArgumentException("Invalid target URL");
        }
        URI uri = URI.create(rawUrl.trim());
        String scheme = uri.getScheme();
        if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("Only http and https URLs are permitted");
        }
        if (uri.getRawUserInfo() != null || uri.getRawFragment() != null
                || uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException("URL must include a valid host without credentials or fragments");
        }
        String host = uri.getHost();
        if (!host.startsWith("[") && isObfuscatedNumericIp(host)) {
            throw new IllegalArgumentException("Non-canonical or obfuscated IP literal not permitted");
        }
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new IllegalArgumentException("Invalid port");
        }
        return uri;
    }

    private static boolean isObfuscatedNumericIp(String host) {
        if (host.matches("^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")) {
            return true;
        }
        if (host.matches("^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){1,3}$")) {
            return !host.matches("^(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}$");
        }
        return false;
    }

    public static boolean isBlockedAddress(InetAddress address, boolean allowPrivateNetwork) {
        Objects.requireNonNull(address);
        byte[] raw = address.getAddress();

        if (address.isMulticastAddress() || address.isAnyLocalAddress() || address.isLinkLocalAddress()) {
            return true;
        }

        // Always block AWS/cloud IMDS addresses even on allowPrivateNetwork targets.
        String hostAddr = address.getHostAddress();
        if ("169.254.169.254".equals(hostAddr) || hostAddr.startsWith("fd00:ec2:")) {
            return true;
        }

        if (address instanceof Inet4Address) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            // 0.0.0.0/8 ("this network"), 169.254.0.0/16 (link-local), 240.0.0.0/4 (reserved/broadcast)
            if (b0 == 0 || (b0 == 169 && b1 == 254) || b0 >= 240) {
                return true;
            }
            if (!allowPrivateNetwork) {
                if (address.isLoopbackAddress() || address.isSiteLocalAddress()) {
                    return true;
                }
                // CGNAT 100.64.0.0/10
                if (b0 == 100 && b1 >= 64 && b1 <= 127) {
                    return true;
                }
            }
            return false;
        }

        if (address instanceof Inet6Address) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            // ::/128 unspecified or ::1 loopback
            if (isAllZero(raw)) {
                return true;
            }
            // IPv4-mapped IPv6 ::ffff:0:0/96
            if (isIpv4Mapped(raw)) {
                try {
                    InetAddress v4 = InetAddress.getByAddress(Arrays.copyOfRange(raw, 12, 16));
                    return isBlockedAddress(v4, allowPrivateNetwork);
                } catch (UnknownHostException e) {
                    return true;
                }
            }
            // NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo 2001:0000::/32
            if ((b0 == 0x00 && b1 == 0x64 && (raw[2] & 0xFF) == 0xFF && (raw[3] & 0xFF) == 0x9B)
                    || (b0 == 0x20 && b1 == 0x02)
                    || (b0 == 0x20 && b1 == 0x01 && raw[2] == 0x00 && raw[3] == 0x00)) {
                return true;
            }
            if (!allowPrivateNetwork) {
                if (address.isLoopbackAddress() || address.isSiteLocalAddress()) {
                    return true;
                }
                // IPv6 Unique Local Addresses fc00::/7 (Java Inet6Address.isSiteLocalAddress misses this!)
                if ((b0 & 0xFE) == 0xFC) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isAllZero(byte[] raw) {
        for (byte b : raw) {
            if (b != 0) return false;
        }
        return true;
    }

    private static boolean isIpv4Mapped(byte[] raw) {
        if (raw.length != 16) return false;
        for (int i = 0; i < 10; i++) {
            if (raw[i] != 0) return false;
        }
        return (raw[10] & 0xFF) == 0xFF && (raw[11] & 0xFF) == 0xFF;
    }

    private static byte[] readBounded(InputStream stream, int maxBytes) throws IOException {
        byte[] buf = new byte[Math.min(4096, maxBytes)];
        var out = new java.io.ByteArrayOutputStream();
        int remaining = maxBytes;
        while (remaining > 0) {
            int n = stream.read(buf, 0, Math.min(buf.length, remaining));
            if (n < 0) break;
            out.write(buf, 0, n);
            remaining -= n;
        }
        return out.toByteArray();
    }
}
