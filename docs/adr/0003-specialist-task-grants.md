# ADR 0003: Java-issued specialist task capabilities

Status: accepted for V1 hardening, 2026-12-02.

## Problem

The specialist previously received the general internal credential and supplied its own `callerClasses`. A compromised specialist could remove that field and reach coordinator-only endpoints. Permission narrowing must be enforced by Java.

## Decision

`SpecialistGrantService` issues random 256-bit opaque tokens, stores only their SHA-256 digests in `specialist_grants`, and derives project/job/service/environment/epoch/lease owner from the running database job. The caller may request one task UUID and source path; Java fixes the only evidence class to `source` and the only tool to `read_revision_file`. A grant expires after two minutes, can be explicitly revoked, and stops authenticating when the job is cancelled, completed, recovered to a new epoch, its lease expires, or project source permission is withdrawn. At most 16 grants may be issued per job epoch, serialized with a job-row lock.

`MachineAuthFilter` grants these credentials only `ROLE_SPECIALIST`. They authenticate only the specialist evidence and task-validation endpoints. The coordinator uses the existing authenticated internal issuance endpoint and transfers only the task credential to the specialist. Task retrieval/cancellation validates the same task capability. Caller-provided classes do not authorize anything. All allowed scope checks and denied authentication/scope decisions are audited without bearer values.

## Alternatives and trade-offs

Signed JWTs would require revocation state anyway and add signing-key management. A new OAuth service is unnecessary for one specialist. Opaque capabilities reuse PostgreSQL and Spring Security and allow immediate policy revocation. They add a DB authorization query per specialist operation. Bearer possession remains authority within the narrow task scope; use protected internal transport and never log tokens. General coordinator identity remains a trusted internal identity across jobs; the model must not receive that credential or control the gateway transport. This change narrows the specialist; it does not claim to sandbox a fully compromised coordinator.

Grant rows are bounded per job epoch and retained with durable job records. Specialist in-memory task retention is separate. A terminal investigation invalidates its grants, so remote specialist task retrieval after investigation completion is denied; durable findings are retrieved from Java instead.

## Verification and learning

`SpecialistGrantIntegrationTest` runs the real Spring HTTP/filter/controller path against PostgreSQL Testcontainers. It checks source-only access, forged caller classes, wrong task/project/job/path/epoch, coordinator-route rejection, expiry, revocation, cancellation, policy removal, hashed storage, audits and issuance capacity.

Trace: coordinator issues grant -> Java locks active job and checks project policy -> specialist sends grant bearer -> filter resolves DB capability -> controller compares task and source path -> evidence gateway rechecks active lease and project policy -> bounded source snapshot persists. If a worker crashes and recovery changes epoch, the old token no longer authenticates.

Interview question: why hash a random bearer token? A database read should not yield reusable credentials; unlike passwords, a uniformly random 256-bit token does not need slow password hashing. Exercise: issue a grant in the integration test, cancel the job, and verify that the same bearer now receives 401 without another evidence snapshot.
