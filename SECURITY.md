# Security Policy & Threat Model (AgentLens V1)

## Core Controls Implemented

- **Default-Deny Scoping & Identity:** Browser sessions use BCrypt cost-12 passwords, `HttpSessionSecurityContextRepository`, `ChangeSessionIdAuthenticationStrategy`, `CsrfAuthenticationStrategy`, `httpOnly` + `SameSite=Strict` session cookies, and CSRF protection (`SessionController`, `SecurityConfiguration`). Machine routes (`/api/v1/webhooks/**`, `/api/v1/deployments`, `/api/v1/agent-runs`) authenticate SHA-256 hashed, revocable project API keys (`ProjectAccessService`, `MachineAuthFilter`) without creating sessions. Internal Java↔Python calls use constant-time `secrets.compare_digest` / `MessageDigest.isEqual` bearer authentication and fail closed (`503`) if unconfigured.
- **SSRF & DNS Rebinding:** `SsrfSafeHttpClient` validates URI schemes/ports/userinfo, disables HTTP redirects (`disableRedirectHandling()`), and enforces IP blocklists at connect time inside Apache HttpClient 5's `DnsResolver` (covering loopback, link-local/IMDS `169.254.169.254` & `fd00:ec2::254`, `0.0.0.0/8`, CGNAT `100.64.0.0/10`, RFC1918, IPv6 ULA `fc00::/7`, `fec0::/10`, IPv4-mapped `::ffff:0:0/96`, 6to4, Teredo, NAT64), exempting private networks only when explicitly configured by an admin on a registered connector.
- **Read-Only Pinned Git Access:** `PinnedGitReader` verifies repository paths against `AGENTLENS_GIT_ALLOWED_ROOTS`, requires explicit 40-char hex SHAs, rejects path traversal and symlink (`120000`) objects, and reads bounded blobs (`<= 16 KiB`) via `git cat-file -p`.
- **Evidence Gateway & Redaction:** `EvidenceGateway` verifies active `RUNNING` lease epoch, project/service scope, tool allowlist, and `model_policies.permitted_classes` before executing queries, applies `SecretRedactor`, persists bounded snapshots, and writes `audit_events`.
- **Model Egress & Capsules:** `ProviderConfig` and `ModelPolicyController` disable hosted egress unless explicitly approved; `CapsuleService` and `tools/capsule_validate.py` enforce schema version `1`, `256 KiB` cap, SHA-256 digest verification, and prohibit executable keys (`script`, `command`, `shell`, `eval`, `exec`, `hook`, `code`).

## Reporting Vulnerabilities

Do not open public issues with exploit payloads or credentials. Report security findings privately to the repository maintainer with reproduction steps against synthetic fixtures only.
