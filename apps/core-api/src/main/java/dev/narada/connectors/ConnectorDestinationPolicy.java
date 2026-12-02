package dev.narada.connectors;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Installation-controlled destination allowlist for private-network monitoring connectors.
 * Project owners cannot approve arbitrary internal targets without matching installation policy.
 */
@Component
public class ConnectorDestinationPolicy {
    public record AllowedOrigin(String scheme, String host, int port) {
        boolean matches(URI uri) {
            int uriPort = effectivePort(uri);
            return scheme.equalsIgnoreCase(uri.getScheme())
                    && host.equalsIgnoreCase(uri.getHost())
                    && (port == uriPort);
        }
    }

    private final List<AllowedOrigin> allowedPrivateOrigins;

    public ConnectorDestinationPolicy(String allowedPrivateTargetsCsv) {
        this.allowedPrivateOrigins = parseOrigins(allowedPrivateTargetsCsv);
    }

    @Autowired
    public ConnectorDestinationPolicy(
            @Value("${agentlens.connectors.allowed-private-targets:}") String allowedPrivateTargetsCsv,
            @Value("${agentlens.connectors.allow-loopback-in-test:false}") boolean ignored) {
        this.allowedPrivateOrigins = parseOrigins(allowedPrivateTargetsCsv);
    }

    public boolean isPrivateTargetPermitted(URI uri) {
        if (uri == null || uri.getHost() == null) {
            return false;
        }
        return allowedPrivateOrigins.stream().anyMatch(origin -> origin.matches(uri));
    }

    /** Verify both static URI policy and resolved IP addresses before registration or connect. */
    public void verifyDestination(String rawUrl, boolean allowPrivateNetwork, SsrfSafeHttpClient.HostResolver resolver)
            throws UnknownHostException {
        URI uri = SsrfSafeHttpClient.validateUri(rawUrl);
        InetAddress[] addresses = resolver.resolve(uri.getHost());
        if (addresses == null || addresses.length == 0) {
            throw new UnknownHostException("No IP addresses resolved for connector host");
        }
        verifyResolvedAddresses(uri, allowPrivateNetwork, addresses);
    }

    public void verifyResolvedAddresses(URI uri, boolean allowPrivateNetwork, InetAddress[] addresses) {
        for (InetAddress address : addresses) {
            if (SsrfSafeHttpClient.isBlockedAddress(address, allowPrivateNetwork)) {
                throw new IllegalArgumentException("Blocked connector destination IP class");
            }
            if (isPrivateOrLoopback(address)) {
                if (!allowPrivateNetwork) {
                    throw new IllegalArgumentException("Private connector target requires explicit private-network opt-in");
                }
                if (!isPrivateTargetPermitted(uri)) {
                    throw new SecurityException("Private connector destination is not in installation allowlist");
                }
            }
        }
    }

    public static boolean isPrivateOrLoopback(InetAddress address) {
        if (address.isLoopbackAddress() || address.isSiteLocalAddress()) {
            return true;
        }
        if (address instanceof Inet4Address) {
            byte[] raw = address.getAddress();
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            return b0 == 10
                    || (b0 == 172 && b1 >= 16 && b1 <= 31)
                    || (b0 == 192 && b1 == 168)
                    || b0 == 127
                    || (b0 == 100 && b1 >= 64 && b1 <= 127);
        }
        return false;
    }

    private static List<AllowedOrigin> parseOrigins(String csv) {
        if (csv == null || csv.isBlank()) {
            return List.of();
        }
        return Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(entry -> {
                    URI u = SsrfSafeHttpClient.validateUri(entry);
                    if ("*".equals(u.getHost())) {
                        throw new IllegalArgumentException("Wildcard host prohibited in connector allowlist");
                    }
                    return new AllowedOrigin(
                            u.getScheme().toLowerCase(Locale.ROOT),
                            u.getHost().toLowerCase(Locale.ROOT),
                            effectivePort(u));
                })
                .toList();
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }
}
