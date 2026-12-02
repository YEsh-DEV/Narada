package dev.narada.api;

import dev.narada.identity.MachineAuthFilter;
import dev.narada.evidence.SpecialistGrantService;
import dev.narada.identity.ProjectAccessService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;

@Configuration
public class SecurityConfiguration {
    @Bean BCryptPasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder(12); }
    @Bean HttpSessionSecurityContextRepository contextRepository() { return new HttpSessionSecurityContextRepository(); }
    @Bean CsrfTokenRepository csrfTokenRepository() { return new HttpSessionCsrfTokenRepository(); }
    @Bean UserDetailsService users(JdbcTemplate jdbc) {
        return username -> jdbc.query("SELECT username,password_hash,enabled FROM users WHERE username=?",
                (rs, n) -> User.withUsername(rs.getString(1)).password(rs.getString(2))
                        .roles("USER").disabled(!rs.getBoolean(3)).build(), username)
                .stream().findFirst().orElseThrow(() -> new UsernameNotFoundException("Invalid credentials"));
    }
    @Bean AuthenticationManager authenticationManager(UserDetailsService users, BCryptPasswordEncoder encoder) {
        var provider = new DaoAuthenticationProvider(users);
        provider.setPasswordEncoder(encoder);
        return new ProviderManager(provider);
    }
    @Bean SecurityFilterChain security(
            HttpSecurity http,
            HttpSessionSecurityContextRepository repository,
            CsrfTokenRepository csrfRepository,
            ProjectAccessService accessService,
            SpecialistGrantService specialistGrants,
            @Value("${agentlens.internal.bearer-secret:}") String internalSecret) throws Exception {
        return http.authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/csrf", "/api/v1/login", "/healthz").permitAll()
                        .requestMatchers("/internal/v1/specialist-evidence/query", "/internal/v1/specialist-grants/validate").hasRole("SPECIALIST")
                        .requestMatchers("/internal/v1/**").hasRole("INTERNAL")
                        .requestMatchers("/api/v1/webhooks/**", "/api/v1/agent-runs").hasRole("MACHINE_INGEST")
                        .requestMatchers("/api/v1/deployments").hasRole("MACHINE_DEPLOY")
                        .requestMatchers("/api/v1/**").authenticated()
                        .anyRequest().denyAll())
                .csrf(csrf -> csrf
                        .csrfTokenRepository(csrfRepository)
                        .ignoringRequestMatchers("/internal/v1/**", "/api/v1/webhooks/**", "/api/v1/deployments", "/api/v1/agent-runs"))
                .securityContext(context -> context.securityContextRepository(repository))
                .addFilterBefore(new MachineAuthFilter(accessService, internalSecret, specialistGrants), UsernamePasswordAuthenticationFilter.class)
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint((request, response, failure) -> response.sendError(401))
                        .accessDeniedHandler((request, response, failure) -> response.sendError(403)))
                .headers(headers -> headers.contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; frame-ancestors 'none'")))
                .logout(logout -> logout.logoutUrl("/api/v1/logout")
                        .deleteCookies("JSESSIONID")
                        .logoutSuccessHandler((request,response,authentication) -> response.setStatus(204)))
                .build();
    }
    @Bean ApplicationRunner bootstrap(JdbcTemplate jdbc,
            @Value("${agentlens.bootstrap.username:admin}") String username,
            @Value("${agentlens.bootstrap.password-hash:}") String hash) {
        return args -> {
            if (hash.isBlank()) return;
            if (!username.matches("[a-zA-Z0-9._-]{1,80}") || !hash.matches("\\$2[aby]\\$12\\$[./A-Za-z0-9]{53}"))
                throw new IllegalArgumentException("Bootstrap requires a valid username and bcrypt cost-12 hash");
            jdbc.update("INSERT INTO users(username,password_hash) VALUES (?,?) ON CONFLICT DO NOTHING",username,hash);
        };
    }
}
