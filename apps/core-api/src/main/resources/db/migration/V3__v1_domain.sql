CREATE TABLE api_keys (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id),
    name varchar(120) NOT NULL,
    key_prefix varchar(16) NOT NULL,
    key_hash char(64) NOT NULL UNIQUE,
    scope varchar(24) NOT NULL CHECK (scope IN ('INGEST', 'DEPLOY', 'READ')),
    created_by varchar(80) NOT NULL REFERENCES users(username),
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX api_keys_project ON api_keys(project_id, created_at DESC);

CREATE TABLE deployments (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    service_id uuid NOT NULL,
    environment varchar(64) NOT NULL,
    delivery_id varchar(128) NOT NULL,
    repo_id varchar(128),
    commit_sha varchar(64),
    provenance varchar(64) NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, delivery_id),
    FOREIGN KEY (project_id, service_id, environment) REFERENCES services(project_id, id, environment)
);
CREATE INDEX deployments_service ON deployments(project_id, service_id, environment, observed_at DESC);

CREATE TABLE service_dependencies (
    project_id uuid NOT NULL,
    source_service_id uuid NOT NULL,
    source_environment varchar(64) NOT NULL,
    target_service_id uuid NOT NULL,
    target_environment varchar(64) NOT NULL,
    relation_kind varchar(16) NOT NULL CHECK (relation_kind IN ('DECLARED', 'OBSERVED')),
    provenance varchar(64) NOT NULL,
    last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (project_id, source_service_id, source_environment, target_service_id, target_environment, relation_kind),
    FOREIGN KEY (project_id, source_service_id, source_environment) REFERENCES services(project_id, id, environment),
    FOREIGN KEY (project_id, target_service_id, target_environment) REFERENCES services(project_id, id, environment)
);

CREATE TABLE connector_configs (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    service_id uuid NOT NULL,
    environment varchar(64) NOT NULL,
    kind varchar(24) NOT NULL CHECK (kind IN ('HEALTH_HTTP', 'PROMETHEUS', 'LOKI', 'GIT')),
    name varchar(120) NOT NULL,
    target_url varchar(512),
    allow_private_network boolean NOT NULL DEFAULT false,
    config_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    secret_ref varchar(128),
    enabled boolean NOT NULL DEFAULT true,
    last_checked_at timestamptz,
    last_status varchar(16) CHECK (last_status IN ('HEALTHY', 'UNHEALTHY', 'UNKNOWN')),
    last_error varchar(256),
    version integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, service_id, environment, kind, name),
    FOREIGN KEY (project_id, service_id, environment) REFERENCES services(project_id, id, environment)
);

CREATE TABLE rules (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    service_id uuid NOT NULL,
    environment varchar(64) NOT NULL,
    kind varchar(24) NOT NULL CHECK (kind IN ('HEALTH_CONSECUTIVE', 'HTTP_ERROR_RATE', 'LATENCY_P95', 'AGENT_RETRY_LOOP')),
    version integer NOT NULL DEFAULT 1,
    config_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    enabled boolean NOT NULL DEFAULT true,
    cooldown_seconds integer NOT NULL DEFAULT 300 CHECK (cooldown_seconds BETWEEN 10 AND 86400),
    UNIQUE (project_id, id),
    FOREIGN KEY (project_id, service_id, environment) REFERENCES services(project_id, id, environment)
);

CREATE TABLE observations (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    service_id uuid NOT NULL,
    environment varchar(64) NOT NULL,
    source_kind varchar(24) NOT NULL,
    status varchar(16) NOT NULL CHECK (status IN ('OK', 'FAILED', 'UNKNOWN')),
    value_num double precision,
    detail_json jsonb NOT NULL DEFAULT '{}'::jsonb,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (project_id, service_id, environment) REFERENCES services(project_id, id, environment)
);
CREATE INDEX observations_recent ON observations(project_id, service_id, environment, observed_at DESC);

CREATE TABLE agent_runs (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    service_id uuid NOT NULL,
    environment varchar(64) NOT NULL,
    run_id varchar(128) NOT NULL,
    status varchar(16) NOT NULL CHECK (status IN ('SUCCEEDED', 'FAILED', 'INCOMPLETE', 'TIMEOUT')),
    complete boolean NOT NULL DEFAULT true,
    total_tool_calls integer NOT NULL DEFAULT 0 CHECK (total_tool_calls >= 0),
    failed_tool_calls integer NOT NULL DEFAULT 0 CHECK (failed_tool_calls >= 0),
    duration_ms bigint NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    events_json jsonb NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, service_id, environment, run_id),
    FOREIGN KEY (project_id, service_id, environment) REFERENCES services(project_id, id, environment)
);

CREATE TABLE evidence_snapshots (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    job_id uuid NOT NULL,
    source_kind varchar(24) NOT NULL,
    classification varchar(16) NOT NULL CHECK (classification IN ('metadata', 'logs', 'source')),
    provenance varchar(512) NOT NULL,
    content text NOT NULL,
    digest_sha256 char(64) NOT NULL,
    complete boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, job_id, id),
    FOREIGN KEY (project_id, job_id) REFERENCES jobs(project_id, id)
);

CREATE TABLE job_progress_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    project_id uuid NOT NULL,
    job_id uuid NOT NULL,
    seq bigint NOT NULL,
    event_type varchar(48) NOT NULL,
    payload_json jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, job_id, seq),
    FOREIGN KEY (project_id, job_id) REFERENCES jobs(project_id, id)
);

CREATE TABLE investigation_reports (
    job_id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    schema_version integer NOT NULL DEFAULT 1,
    outcome varchar(24) NOT NULL CHECK (outcome IN ('HYPOTHESIS', 'INCONCLUSIVE', 'FIXTURE')),
    report_json jsonb NOT NULL,
    reference_verified boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (project_id, job_id) REFERENCES jobs(project_id, id)
);

CREATE TABLE test_specs (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    incident_id uuid,
    title varchar(200) NOT NULL,
    spec_json jsonb NOT NULL,
    approved_by varchar(80) REFERENCES users(username),
    approved_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, id),
    FOREIGN KEY (project_id, incident_id) REFERENCES incidents(project_id, id)
);

CREATE TABLE test_runs (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    spec_id uuid NOT NULL,
    fixture_name varchar(120) NOT NULL,
    overall_result varchar(16) NOT NULL CHECK (overall_result IN ('PASS', 'FAIL', 'INCONCLUSIVE', 'ERROR')),
    results_json jsonb NOT NULL,
    executed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (project_id, spec_id) REFERENCES test_specs(project_id, id)
);

CREATE TABLE capsules (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    incident_id uuid NOT NULL,
    sha256_digest char(64) NOT NULL,
    capsule_json jsonb NOT NULL,
    approved_by varchar(80) REFERENCES users(username),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (project_id, incident_id) REFERENCES incidents(project_id, id)
);

CREATE TABLE model_policies (
    project_id uuid PRIMARY KEY REFERENCES projects(id),
    provider varchar(16) NOT NULL CHECK (provider IN ('none', 'ollama', 'openai')),
    model varchar(128),
    endpoint varchar(256),
    hosted_egress_approved boolean NOT NULL DEFAULT false,
    permitted_classes jsonb NOT NULL DEFAULT '["metadata"]'::jsonb,
    qualification_fingerprint char(64),
    qualified_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
