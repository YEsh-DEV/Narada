# ADR 0001: V1 Control Plane, PostgreSQL Outbox, and RabbitMQ Quorum Dispatch

- **Status:** Accepted
- **Date:** 2026-12-01

## Context

AgentLens V1 coordinates incident detection, bounded evidence retrieval, and asynchronous AI/fixture investigations without introducing V2 telemetry warehouses (ClickHouse, NATS JetStream, OTLP ingestion).

## Decision

- Use a Java 21 / Spring Boot 4.2 modular monolith (`apps/core-api`) backed by PostgreSQL + Flyway (`V1`–`V3`) as the sole authoritative store for projects, services, incidents, jobs, outbox rows, evidence snapshots, reports, assertions, and capsules.
- Use RabbitMQ 4.4 quorum queues (`agentlens.investigations.v1` + DLX `agentlens.jobs.dead.v1`) solely for durable task notifications with `confirmSelect()`, `mandatory=true` return checks, `basicQos(1)`, and manual `basicAck`/`basicReject(false)` (`RabbitTransport`, `InvestigationDispatcher`).
- Use monotonically increasing `lease_epoch` fencing in `JobStore.claim`, `renew`, `complete`, and `fail` so stale workers cannot overwrite newer state.

## Consequences

- Duplicate RabbitMQ deliveries and relay crashes are safe and idempotent.
- If RabbitMQ is unavailable, `JobStore.recover()` and the `outbox` table retain full durability without dual job authorities.
