CREATE TABLE specialist_grants (
    token_hash char(64) PRIMARY KEY,
    project_id uuid NOT NULL,
    job_id uuid NOT NULL,
    service_id uuid NOT NULL,
    environment varchar(64) NOT NULL,
    task_id uuid NOT NULL UNIQUE,
    lease_epoch bigint NOT NULL CHECK (lease_epoch > 0),
    lease_owner uuid NOT NULL,
    evidence_class varchar(16) NOT NULL CHECK (evidence_class = 'source'),
    source_path varchar(200) NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (project_id, job_id) REFERENCES jobs(project_id, id),
    FOREIGN KEY (project_id, service_id, environment) REFERENCES services(project_id, id, environment)
);
CREATE INDEX specialist_grants_job ON specialist_grants(project_id, job_id, lease_epoch);
