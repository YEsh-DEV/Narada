import { useState, type FormEvent } from 'react';
import { errorMessage, list, object, request, segment } from './api';
import { date, ErrorNotice, Status, useResource } from './components';

type ApiKeyMeta = { id: string; name: string; keyPrefix: string; scope: string; revokedAt: string | null };
type AuditRow = { id: number; actor: string; action: string; resourceId: string | null; createdAt: string };

export function Settings({ projectId }: { projectId: string }) {
  const base = `/api/v1/projects/${segment(projectId)}`;
  const policy = useResource(async (signal) => object(await request(`${base}/model-policy`, { signal })), [projectId]);
  const keys = useResource(async (signal) => list(await request(`${base}/api-keys`, { signal }), (v) => {
    const x = object(v);
    return {
      id: String(x.id),
      name: String(x.name),
      keyPrefix: String(x.keyPrefix),
      scope: String(x.scope),
      revokedAt: x.revokedAt == null ? null : String(x.revokedAt),
    } satisfies ApiKeyMeta;
  }), [projectId]);
  const audit = useResource(async (signal) => list(await request(`${base}/audit?limit=30`, { signal }), (v) => {
    const x = object(v);
    return {
      id: Number(x.id),
      actor: String(x.actor),
      action: String(x.action),
      resourceId: x.resourceId == null ? null : String(x.resourceId),
      createdAt: String(x.createdAt),
    } satisfies AuditRow;
  }), [projectId]);
  const doctor = useResource(async (signal) => object(await request('/api/v1/doctor', { signal })), []);

  const [error, setError] = useState('');
  const [createdSecret, setCreatedSecret] = useState('');
  const [saving, setSaving] = useState(false);

  async function saveModelPolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const classes = ['metadata'];
    if (values.get('cls_logs') === 'on') classes.push('logs');
    if (values.get('cls_source') === 'on') classes.push('source');
    setSaving(true);
    setError('');
    try {
      await request(`${base}/model-policy`, {
        method: 'PUT',
        body: JSON.stringify({
          provider: String(values.get('provider')),
          model: String(values.get('model') ?? '').trim() || null,
          endpoint: String(values.get('endpoint') ?? '').trim() || null,
          hostedEgressApproved: values.get('hostedApproved') === 'on',
          permittedClasses: classes,
        }),
      });
      policy.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  async function qualifyPolicy() {
    setError('');
    try {
      await request(`${base}/model-policy/qualify`, { method: 'POST', body: '{}' });
      policy.refresh();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function createApiKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    setError('');
    try {
      const res = object(await request(`${base}/api-keys`, {
        method: 'POST',
        body: JSON.stringify({ name: String(values.get('name')).trim(), scope: String(values.get('scope')) }),
      }));
      setCreatedSecret(String(res.plaintextKey ?? ''));
      form.reset();
      keys.refresh();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function revokeKey(id: string) {
    setError('');
    try {
      await request(`${base}/api-keys/${segment(id)}`, { method: 'DELETE' });
      keys.refresh();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <section>
      <header className="page-heading">
        <div>
          <p className="eyebrow">Security & Operations</p>
          <h1>Settings, Model Policy & Audit</h1>
          <p>BYOLLM destination policy, project API keys, audit log, and system diagnostics.</p>
        </div>
      </header>

      {error && <ErrorNotice error={error} />}

      <div className="grid-cards">
        <div className="panel">
          <h2>Model egress & qualification</h2>
          {policy.data && (
            <>
              <p>Provider: <strong>{String(policy.data.provider)}</strong> {policy.data.qualifiedAt ? <Status value="PASS" /> : <Status value="UNKNOWN" />}</p>
              <form onSubmit={saveModelPolicy}>
                <label htmlFor="mp-provider">Provider</label>
                <select id="mp-provider" name="provider" defaultValue={String(policy.data.provider ?? 'none')}>
                  <option value="none">none (deterministic mode)</option>
                  <option value="ollama">ollama (local IP)</option>
                  <option value="openai">openai (hosted, approval required)</option>
                </select>
                <label htmlFor="mp-model">Model</label>
                <input id="mp-model" name="model" defaultValue={policy.data.model == null ? '' : String(policy.data.model)} placeholder="llama3.2" />
                <label htmlFor="mp-endpoint">Endpoint</label>
                <input id="mp-endpoint" name="endpoint" defaultValue={policy.data.endpoint == null ? '' : String(policy.data.endpoint)} placeholder="http://127.0.0.1:11434" />
                <label><input type="checkbox" name="cls_logs" style={{ width: 'auto', marginRight: 8 }} />Permit logs classification</label>
                <label><input type="checkbox" name="cls_source" style={{ width: 'auto', marginRight: 8 }} />Permit source classification</label>
                <label><input type="checkbox" name="hostedApproved" style={{ width: 'auto', marginRight: 8 }} />Explicit hosted egress approval</label>
                <div className="actions">
                  <button disabled={saving}>Save policy</button>
                  <button type="button" className="secondary" onClick={qualifyPolicy}>Qualify model</button>
                </div>
              </form>
            </>
          )}
        </div>

        <div className="panel">
          <h2>System diagnostics (Doctor)</h2>
          {doctor.loading && <p role="status">Running diagnostics…</p>}
          {doctor.error && <ErrorNotice error={doctor.error} retry={doctor.refresh} />}
          {doctor.data && <pre>{JSON.stringify(doctor.data, null, 2)}</pre>}
        </div>
      </div>

      <div className="panel">
        <h2>Project API keys</h2>
        {createdSecret && (
          <div className="notice">
            <strong>Copy this API key now — it will not be shown again:</strong>
            <code className="mono">{createdSecret}</code>
          </div>
        )}
        <form className="toolbar" onSubmit={createApiKey}>
          <input name="name" required maxLength={120} placeholder="ci-deploy-key" aria-label="API key name" />
          <select name="scope" defaultValue="INGEST" aria-label="API key scope">
            <option value="INGEST">INGEST</option>
            <option value="DEPLOY">DEPLOY</option>
            <option value="READ">READ</option>
          </select>
          <button>Create API key</button>
        </form>
        {keys.data && keys.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Prefix</th><th>Scope</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                {keys.data.map((k) => (
                  <tr key={k.id}>
                    <td>{k.name}</td>
                    <td className="mono">{k.keyPrefix}…</td>
                    <td>{k.scope}</td>
                    <td>{k.revokedAt ? 'Revoked' : 'Active'}</td>
                    <td>{!k.revokedAt && <button type="button" className="secondary" onClick={() => revokeKey(k.id)}>Revoke</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {audit.data && (
        <div className="panel">
          <h2>Audit events</h2>
          <div className="table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Actor</th><th>Action</th><th>Resource</th><th>Timestamp</th></tr></thead>
              <tbody>
                {audit.data.map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.id}</td>
                    <td className="mono">{a.actor}</td>
                    <td className="mono">{a.action}</td>
                    <td className="mono">{a.resourceId ?? '—'}</td>
                    <td>{date(a.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
