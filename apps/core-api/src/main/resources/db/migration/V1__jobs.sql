CREATE TABLE projects (id uuid PRIMARY KEY);
CREATE TABLE services (
    project_id uuid NOT NULL REFERENCES projects(id),
    id uuid NOT NULL,
    environment varchar(64) NOT NULL CHECK (length(environment) > 0),
    PRIMARY KEY (project_id, id, environment)
);
CREATE TABLE jobs (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    service_id uuid NOT NULL,
    environment varchar(64) NOT NULL,
    request_key uuid NOT NULL,
    state varchar(16) NOT NULL DEFAULT 'QUEUED'
        CHECK (state IN ('QUEUED','RUNNING','RETRY_WAIT','SUCCEEDED','INCONCLUSIVE','FAILED','CANCELLED')),
    attempt integer NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    max_attempts integer NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 5),
    lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    lease_owner uuid,
    lease_until timestamptz,
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, service_id, environment, request_key),
    UNIQUE (project_id, id),
    FOREIGN KEY (project_id, service_id, environment) REFERENCES services(project_id, id, environment),
    CHECK ((state = 'RUNNING' AND lease_owner IS NOT NULL AND lease_until IS NOT NULL)
        OR (state <> 'RUNNING' AND lease_owner IS NULL AND lease_until IS NULL))
);
CREATE TABLE outbox (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    job_id uuid NOT NULL,
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    published_at timestamptz,
    publish_owner uuid,
    publish_until timestamptz,
    CHECK ((publish_owner IS NULL) = (publish_until IS NULL)),
    FOREIGN KEY (project_id, job_id) REFERENCES jobs(project_id, id)
);
CREATE INDEX outbox_due ON outbox(due_at, id) WHERE published_at IS NULL;
CREATE INDEX jobs_expired ON jobs(lease_until) WHERE state = 'RUNNING';
CREATE INDEX jobs_retry ON jobs(due_at) WHERE state = 'RETRY_WAIT';
