package dev.narada.api;

import dev.narada.identity.MachineAuthFilter;
import dev.narada.identity.ProjectAccessService;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class MachineAuthSecurityTest {

    @Test
    void internalRouteFailsClosedWhenUnconfiguredAndRejectsBadBearer() throws Exception {
        ProjectAccessService access = mock(ProjectAccessService.class);
        var unconfigured = new MachineAuthFilter(access, "");

        var req = new MockHttpServletRequest("POST", "/internal/v1/evidence/query");
        req.addHeader("Authorization", "Bearer some-token");
        var res = new MockHttpServletResponse();
        unconfigured.doFilter(req, res, new MockFilterChain());
        assertThat(res.getStatus()).isEqualTo(503);

        var configured = new MachineAuthFilter(access, "correct-internal-secret-32-chars!");
        var badReq = new MockHttpServletRequest("POST", "/internal/v1/evidence/query");
        badReq.addHeader("Authorization", "Bearer wrong-token");
        var badRes = new MockHttpServletResponse();
        configured.doFilter(badReq, badRes, new MockFilterChain());
        assertThat(badRes.getStatus()).isEqualTo(401);

        var okReq = new MockHttpServletRequest("POST", "/internal/v1/evidence/query");
        okReq.addHeader("Authorization", "Bearer correct-internal-secret-32-chars!");
        var okRes = new MockHttpServletResponse();
        try {
            configured.doFilter(okReq, okRes, (request, response) ->
                    assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                            .extracting("authority").contains("ROLE_INTERNAL"));
            assertThat(okRes.getStatus()).isEqualTo(200);
            assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void machineRouteAuthenticatesHashedProjectApiKeyWithoutSession() throws Exception {
        ProjectAccessService access = mock(ProjectAccessService.class);
        UUID keyId = UUID.randomUUID();
        UUID projId = UUID.randomUUID();
        when(access.authenticateApiKey("al_valid_project_key_123456"))
                .thenReturn(Optional.of(new ProjectAccessService.AuthenticatedKey(keyId, projId, "INGEST", "ci")));

        var filter = new MachineAuthFilter(access, "secret");

        var deniedReq = new MockHttpServletRequest("POST", "/api/v1/webhooks/alerts");
        var deniedRes = new MockHttpServletResponse();
        filter.doFilter(deniedReq, deniedRes, new MockFilterChain());
        assertThat(deniedRes.getStatus()).isEqualTo(401);

        var okReq = new MockHttpServletRequest("POST", "/api/v1/webhooks/alerts");
        okReq.addHeader("X-AgentLens-Api-Key", "al_valid_project_key_123456");
        var okRes = new MockHttpServletResponse();
        try {
            filter.doFilter(okReq, okRes, (request, response) ->
                    assertThat(SecurityContextHolder.getContext().getAuthentication().getPrincipal())
                            .isInstanceOf(ProjectAccessService.AuthenticatedKey.class));
            assertThat(okRes.getStatus()).isEqualTo(200);
            assertThat(okReq.getSession(false)).isNull();
            assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void bcryptEncoderUsesCost12AndSha256IsDeterministic() {
        var encoder = new BCryptPasswordEncoder(12);
        String hash = encoder.encode("demo-pass");
        assertThat(hash).startsWith("$2a$12$");
        assertThat(encoder.matches("demo-pass", hash)).isTrue();
        assertThat(ProjectAccessService.sha256Hex("al_test"))
                .hasSize(64)
                .isEqualTo(ProjectAccessService.sha256Hex("al_test"));
    }
}
