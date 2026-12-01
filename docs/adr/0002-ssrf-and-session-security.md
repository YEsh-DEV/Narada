# ADR 0002: Session/CSRF Authentication and Connect-Time SSRF Pinning

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Browser dashboard routes require session + CSRF protection, machine webhook/CI routes require stateless project-scoped credentials, and HTTP connectors/probes must resist SSRF and DNS-rebinding TOCTOU attacks while supporting explicit self-hosted Compose targets.

## Decision

- Isolate browser routes (`HttpSessionSecurityContextRepository`, `ChangeSessionIdAuthenticationStrategy`, `CsrfAuthenticationStrategy`, `HttpSessionCsrfTokenRepository`) from stateless machine/internal routes (`MachineAuthFilter` verifying SHA-256 hashed project API keys or constant-time internal bearer secrets).
- Implement connector HTTP calls via Apache HttpClient 5 (`PoolingHttpClientConnectionManagerBuilder.setDnsResolver(...)` + `disableRedirectHandling()`) in `SsrfSafeHttpClient` so every resolved A/AAAA record—including IPv6 ULA `fc00::/7` and CGNAT `100.64.0.0/10`—is validated at socket connect time.

## Consequences

- Eliminates TOCTOU DNS rebinding between pre-check and TCP connect while preserving TLS SNI and hostname verification.
- Self-hosted private targets (e.g., Compose Prometheus/Loki) require explicit `allowPrivateNetwork=true` on an admin-created connector, while cloud IMDS (`169.254.169.254`, `fd00:ec2::254`) remains unconditionally blocked.
