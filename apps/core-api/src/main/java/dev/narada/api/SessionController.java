package dev.narada.api;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.security.Principal;
import java.util.Map;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.session.ChangeSessionIdAuthenticationStrategy;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfAuthenticationStrategy;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.web.bind.annotation.*;

@RestController
public class SessionController {
    private final AuthenticationManager authentication;
    private final HttpSessionSecurityContextRepository repository;
    private final CsrfTokenRepository csrfRepository;
    public SessionController(AuthenticationManager authentication, HttpSessionSecurityContextRepository repository, CsrfTokenRepository csrfRepository) {
        this.authentication=authentication; this.repository=repository; this.csrfRepository=csrfRepository;
    }
    public record Login(@NotBlank @Size(max=80) String username, @NotBlank @Size(max=72) String password) {}
    @GetMapping("/api/v1/csrf") Map<String,String> csrf(CsrfToken token) {
        return Map.of("token",token.getToken(),"headerName",token.getHeaderName());
    }
    @PostMapping("/api/v1/login") Map<String,String> login(@Valid @RequestBody Login login,
            HttpServletRequest request, HttpServletResponse response) {
        var authenticated=authentication.authenticate(UsernamePasswordAuthenticationToken.unauthenticated(login.username(),login.password()));
        new ChangeSessionIdAuthenticationStrategy().onAuthentication(authenticated,request,response);
        new CsrfAuthenticationStrategy(csrfRepository).onAuthentication(authenticated,request,response);
        var context=SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authenticated);
        SecurityContextHolder.setContext(context);
        repository.saveContext(context,request,response);
        return Map.of("username",authenticated.getName());
    }
    @GetMapping("/api/v1/session") Map<String,String> session(Principal principal) { return Map.of("username",principal.getName()); }
    @GetMapping("/healthz") Map<String,String> health() { return Map.of("status","UP"); }
}
