package dev.narada.identity;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/** Authenticates machine routes via hashed project API key and internal routes via shared secret. */
public final class MachineAuthFilter extends OncePerRequestFilter {
    private final ProjectAccessService access;
    private final String internalSecret;

    public MachineAuthFilter(ProjectAccessService access, String internalSecret) {
        this.access = access;
        this.internalSecret = internalSecret == null ? "" : internalSecret.trim();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        if (path.startsWith("/internal/v1/")) {
            if (internalSecret.isEmpty()) {
                writeJsonError(response, 503, "Internal endpoint unavailable");
                return;
            }
            String bearer = extractBearer(request);
            if (bearer == null || !MessageDigest.isEqual(
                    bearer.getBytes(StandardCharsets.UTF_8),
                    internalSecret.getBytes(StandardCharsets.UTF_8))) {
                writeJsonError(response, 401, "Unauthorized");
                return;
            }
            var auth = UsernamePasswordAuthenticationToken.authenticated(
                    "internal-intelligence", null, List.of(new SimpleGrantedAuthority("ROLE_INTERNAL")));
            runWithIsolatedContext(auth, request, response, chain);
            return;
        }

        if (isMachineRoute(path)) {
            String key = request.getHeader("X-AgentLens-Api-Key");
            if (key == null || key.isBlank()) {
                key = extractBearer(request);
            }
            var authenticated = access.authenticateApiKey(key);
            if (authenticated.isEmpty()) {
                writeJsonError(response, 401, "Unauthorized");
                return;
            }
            var apiKey = authenticated.get();
            var auth = UsernamePasswordAuthenticationToken.authenticated(
                    apiKey, null, List.of(new SimpleGrantedAuthority("ROLE_MACHINE_" + apiKey.scope())));
            runWithIsolatedContext(auth, request, response, chain);
            return;
        }

        chain.doFilter(request, response);
    }

    private static void writeJsonError(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
        response.getWriter().flush();
    }

    private static void runWithIsolatedContext(
            UsernamePasswordAuthenticationToken auth,
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain) throws ServletException, IOException {
        var previous = SecurityContextHolder.getContext();
        boolean hadAuthenticatedUser = previous != null && previous.getAuthentication() != null
                && previous.getAuthentication().isAuthenticated();
        var isolated = SecurityContextHolder.createEmptyContext();
        isolated.setAuthentication(auth);
        SecurityContextHolder.setContext(isolated);
        try {
            chain.doFilter(request, response);
        } finally {
            if (hadAuthenticatedUser) {
                SecurityContextHolder.setContext(previous);
            }
        }
    }

    public static boolean isMachineRoute(String path) {
        return path.startsWith("/api/v1/webhooks/")
                || "/api/v1/deployments".equals(path)
                || "/api/v1/agent-runs".equals(path);
    }

    private static String extractBearer(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return null;
        }
        String token = header.substring(7).trim();
        return token.isEmpty() || token.length() > 512 ? null : token;
    }
}
