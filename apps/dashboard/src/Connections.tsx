import { useState, type FormEvent } from 'react';
import { errorMessage, list, object, request, segment, service } from './api';
import { date, Empty, ErrorNotice, Status, useResource } from './components';

type Connection = {
  id: string;
  serviceId: string;
  environment: string;
  kind: string;
  name: string;
  targetUrl: string | null;
  allowPrivateNetwork: boolean;
  secretConfigured: boolean;
  enabled: boolean;
  lastStatus: string | null;
  lastError: string | null;
  lastCheckedAt: string | null;
};

type Deployment = {
  id: string;
  serviceId: string;
  environment: string;
  deliveryId: string;
  repoId: string | null;
  commitSha: string | null;
  provenance: string;
  observedAt: string;
};

function decodeConnection(v: unknown): Connection {
  const x = object(v);
  return {
    id: String(x.id),
    serviceId: String(x.serviceId),
    environment: String(x.environment),
    kind: String(x.kind),
    name: String(x.name),
    targetUrl: x.targetUrl == null ? null : String(x.targetUrl),
    allowPrivateNetwork: Boolean(x.allowPrivateNetwork),
    secretConfigured: Boolean(x.secretConfigured),
    enabled: Boolean(x.enabled),
    lastStatus: x.lastStatus == null ? null : String(x.lastStatus),
    lastError: x.lastError == null ? null : String(x.lastError),
    lastCheckedAt: x.lastCheckedAt == null ? null : String(x.lastCheckedAt),
  };
}

function decodeDeployment(v: unknown): Deployment {
  const x = object(v);
  return {
    id: String(x.id),
    serviceId: String(x.serviceId),
    environment: String(x.environment),
    deliveryId: String(x.deliveryId),
    repoId: x.repoId == null ? null : String(x.repoId),
    commitSha: x.commitSha == null ? null : String(x.commitSha),
    provenance: String(x.provenance),
    observedAt: String(x.observedAt),
  };
}

export function Connections({ projectId }: { projectId: string }) {
  const base = `/api/v1/projects/${segment(projectId)}`;
  const services = useResource(async (signal) => list(await request(`${base}/services`, { signal }), service), [projectId]);
  const connections = useResource(async (signal) => list(await request(`${base}/connections`, { signal }), decodeConnection), [projectId]);
  const deployments = useResource(async (signal) => list(await request(`${base}/deployments`, { signal }), decodeDeployment), [projectId]);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);

  async function addConnection(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const selected = services.data?.find((s) => `${s.id}:${s.environment}` === values.get('service'));
    if (!selected) return;
    setSaving(true);
    setError('');
    try {
      await request(`${base}/connections`, {
        method: 'POST',
        body: JSON.stringify({
          serviceId: selected.id,
          environment: selected.environment,
          kind: String(values.get('kind')),
          name: String(values.get('name')).trim(),
          targetUrl: String(values.get('targetUrl')).trim(),
          allowPrivateNetwork: values.get('allowPrivate') === 'on',
        }),
      });
      form.reset();
      connections.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  async function checkConnection(id: string) {
    setError('');
    try {
      await request(`${base}/connections/${segment(id)}/check`, { method: 'POST', body: '{}' });
      connections.refresh();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function recordDeployment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const selected = services.data?.find((s) => `${s.id}:${s.environment}` === values.get('service'));
    if (!selected) return;
    setSaving(true);
    setError('');
    try {
      await request(`${base}/deployments`, {
        method: 'POST',
        body: JSON.stringify({
          serviceId: selected.id,
          environment: selected.environment,
          deliveryId: crypto.randomUUID(),
          repoId: String(values.get('repoId') ?? '').trim() || null,
          commitSha: String(values.get('commitSha') ?? '').trim() || null,
          provenance: String(values.get('provenance') ?? 'manual-ui').trim(),
        }),
      });
      form.reset();
      deployments.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section>
      <header className="page-heading">
        <div>
          <p className="eyebrow">Observability & Git</p>
          <h1>Connections & Deployments</h1>
          <p>Admin-approved connector endpoints and immutable commit provenance.</p>
        </div>
        <button type="button" className="secondary" onClick={() => { connections.refresh(); deployments.refresh(); }}>
          Refresh
        </button>
      </header>

      {error && <ErrorNotice error={error} />}
      {connections.loading && <p role="status">Loading connections…</p>}
      {connections.error && <ErrorNotice error={connections.error} retry={connections.refresh} />}

      {connections.data && (connections.data.length ? (
        <div className="table-wrap">
          <table>
            <caption className="sr-only">Configured connectors</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Kind</th>
                <th scope="col">Target</th>
                <th scope="col">Status</th>
                <th scope="col">Last checked</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {connections.data.map((c) => (
                <tr key={c.id}>
                  <td><strong>{c.name}</strong><div className="subtle">{c.environment}</div></td>
                  <td className="mono">{c.kind}</td>
                  <td className="mono">{c.targetUrl ?? 'Not set'}</td>
                  <td>
                    <Status value={c.lastStatus ?? 'UNKNOWN'} />
                    {c.lastError && <div className="hint">{c.lastError}</div>}
                  </td>
                  <td>{c.lastCheckedAt ? date(c.lastCheckedAt) : 'Never checked'}</td>
                  <td>
                    <button type="button" className="secondary" onClick={() => checkConnection(c.id)}>
                      Test connection
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty title="No connections configured">
          Register an approved health probe, Prometheus, Loki, or pinned Git repository below.
        </Empty>
      ))}

      <div className="grid-cards">
        <form className="panel" onSubmit={addConnection}>
          <h2>Add connector</h2>
          <label htmlFor="conn-service">Service</label>
          <select id="conn-service" name="service" required defaultValue="">
            <option value="" disabled>Select service</option>
            {services.data?.map((s) => (
              <option key={`${s.id}:${s.environment}`} value={`${s.id}:${s.environment}`}>
                {s.name} · {s.environment}
              </option>
            ))}
          </select>
          <label htmlFor="conn-kind">Kind</label>
          <select id="conn-kind" name="kind" defaultValue="HEALTH_HTTP">
            <option value="HEALTH_HTTP">HEALTH_HTTP</option>
            <option value="PROMETHEUS">PROMETHEUS</option>
            <option value="LOKI">LOKI</option>
            <option value="GIT">GIT</option>
          </select>
          <label htmlFor="conn-name">Name</label>
          <input id="conn-name" name="name" required maxLength={120} placeholder="health-probe" />
          <label htmlFor="conn-url">Target URL or local Git path</label>
          <input id="conn-url" name="targetUrl" required maxLength={512} placeholder="http://127.0.0.1:8081/healthz" />
          <label>
            <input type="checkbox" name="allowPrivate" style={{ width: 'auto', marginRight: 8 }} />
            Allow private Compose/loopback network
          </label>
          <button disabled={saving || !services.data?.length}>Save connector</button>
        </form>

        <form className="panel" onSubmit={recordDeployment}>
          <h2>Record deployment revision</h2>
          <label htmlFor="dep-service">Service</label>
          <select id="dep-service" name="service" required defaultValue="">
            <option value="" disabled>Select service</option>
            {services.data?.map((s) => (
              <option key={`${s.id}:${s.environment}`} value={`${s.id}:${s.environment}`}>
                {s.name} · {s.environment}
              </option>
            ))}
          </select>
          <label htmlFor="dep-repo">Repository ID</label>
          <input id="dep-repo" name="repoId" maxLength={128} placeholder="paycore/settlement" />
          <label htmlFor="dep-sha">Commit SHA (40 hex chars, optional if unknown)</label>
          <input id="dep-sha" name="commitSha" maxLength={64} pattern="^([0-9a-f]{7,64})?$" placeholder="leave blank if unknown" />
          <label htmlFor="dep-prov">Provenance</label>
          <input id="dep-prov" name="provenance" required maxLength={64} defaultValue="ci-webhook" />
          <button disabled={saving || !services.data?.length}>Record deployment</button>
        </form>
      </div>

      {deployments.data && deployments.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <caption className="sr-only">Recorded deployments</caption>
            <thead>
              <tr>
                <th scope="col">Environment</th>
                <th scope="col">Repository</th>
                <th scope="col">Commit SHA</th>
                <th scope="col">Provenance</th>
                <th scope="col">Observed</th>
              </tr>
            </thead>
            <tbody>
              {deployments.data.map((d) => (
                <tr key={d.id}>
                  <td>{d.environment}</td>
                  <td className="mono">{d.repoId ?? 'Unknown'}</td>
                  <td className="mono">{d.commitSha ?? 'Unknown'}</td>
                  <td>{d.provenance}</td>
                  <td>{date(d.observedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
