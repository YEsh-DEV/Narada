ALTER TABLE projects ADD COLUMN name varchar(100) NOT NULL DEFAULT 'Project';
ALTER TABLE services ADD COLUMN name varchar(100) NOT NULL DEFAULT 'Service';
CREATE UNIQUE INDEX services_name ON services(project_id,environment,name);
CREATE TABLE users (username varchar(80) PRIMARY KEY, password_hash varchar(100) NOT NULL, enabled boolean NOT NULL DEFAULT true);
CREATE TABLE memberships (
 project_id uuid REFERENCES projects(id), username varchar(80) REFERENCES users(username),
 role varchar(10) NOT NULL CHECK(role IN ('OWNER','EDITOR','VIEWER')), PRIMARY KEY(project_id,username)
);
CREATE TABLE incidents (
 id uuid PRIMARY KEY, project_id uuid NOT NULL, service_id uuid NOT NULL, environment varchar(64) NOT NULL,
 title varchar(200) NOT NULL, fingerprint varchar(128) NOT NULL,
 severity varchar(10) NOT NULL CHECK(severity IN ('INFO','WARNING','CRITICAL')),
 status varchar(16) NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','ACKNOWLEDGED','RESOLVED')),
 version integer NOT NULL DEFAULT 0, occurrence_count bigint NOT NULL DEFAULT 1,
 first_seen timestamptz NOT NULL DEFAULT clock_timestamp(), last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(project_id,id), FOREIGN KEY(project_id,service_id,environment) REFERENCES services(project_id,id,environment)
);
CREATE UNIQUE INDEX incidents_active ON incidents(project_id,service_id,environment,fingerprint) WHERE status <> 'RESOLVED';
CREATE INDEX incidents_listing ON incidents(project_id,last_seen DESC,id);
CREATE TABLE alerts (project_id uuid NOT NULL, event_id uuid NOT NULL, incident_id uuid,
 PRIMARY KEY(project_id,event_id), FOREIGN KEY(project_id,incident_id) REFERENCES incidents(project_id,id));
ALTER TABLE jobs ADD COLUMN incident_id uuid;
ALTER TABLE jobs ADD FOREIGN KEY(project_id,incident_id) REFERENCES incidents(project_id,id);
CREATE TABLE audit_events (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 project_id uuid REFERENCES projects(id), actor varchar(80) NOT NULL, action varchar(80) NOT NULL,
 resource_id uuid, created_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE INDEX audit_project ON audit_events(project_id,id DESC);
