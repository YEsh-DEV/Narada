import { useState, type FormEvent } from 'react';
import { errorMessage, list, object, request, segment } from './api';
import { date, Empty, ErrorNotice, Status, useResource } from './components';

type TestSpec = {
  id: string;
  incidentId: string | null;
  title: string;
  approvedBy: string | null;
  approvedAt: string | null;
  createdAt: string;
};

type Capsule = {
  id: string;
  incidentId: string;
  sha256Digest: string;
  document: unknown;
  createdAt: string;
};

function decodeSpec(v: unknown): TestSpec {
  const x = object(v);
  return {
    id: String(x.id),
    incidentId: x.incidentId == null ? null : String(x.incidentId),
    title: String(x.title),
    approvedBy: x.approvedBy == null ? null : String(x.approvedBy),
    approvedAt: x.approvedAt == null ? null : String(x.approvedAt),
    createdAt: String(x.createdAt),
  };
}

function decodeCapsule(v: unknown): Capsule {
  const x = object(v);
  return {
    id: String(x.id),
    incidentId: String(x.incidentId),
    sha256Digest: String(x.sha256Digest),
    document: x.document,
    createdAt: String(x.createdAt),
  };
}

export function TestLab({ projectId }: { projectId: string }) {
  const base = `/api/v1/projects/${segment(projectId)}`;
  const specs = useResource(async (signal) => list(await request(`${base}/tests`, { signal }), decodeSpec), [projectId]);
  const capsules = useResource(async (signal) => list(await request(`${base}/capsules`, { signal }), decodeCapsule), [projectId]);
  const [error, setError] = useState('');
  const [lastRun, setLastRun] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);

  async function createSpec(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    setSaving(true);
    setError('');
    try {
      const assertions = JSON.parse(String(values.get('assertionsJson')));
      await request(`${base}/tests`, {
        method: 'POST',
        body: JSON.stringify({
          title: String(values.get('title')).trim(),
          assertions,
        }),
      });
      form.reset();
      specs.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  async function approveSpec(id: string) {
    setError('');
    try {
      await request(`${base}/tests/${segment(id)}/approve`, { method: 'POST', body: '{}' });
      specs.refresh();
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  async function runFixture(specId: string, broken: boolean) {
    setError('');
    try {
      const fixture = broken
        ? { complete: true, runStatus: 'FAILED', httpStatus: 500, latencyMs: 1200, body: 'ERROR', toolEvents: [{ seq: 1, tool: 'refund' }, { seq: 2, tool: 'refund' }, { seq: 3, tool: 'refund' }] }
        : { complete: true, runStatus: 'SUCCEEDED', httpStatus: 200, latencyMs: 95, body: 'OK', toolEvents: [{ seq: 1, tool: 'verify_order' }, { seq: 2, tool: 'refund' }] };
      const res = await request(`${base}/tests/${segment(specId)}/runs`, {
        method: 'POST',
        body: JSON.stringify({ fixtureName: broken ? 'broken-fixture' : 'fixed-fixture', fixture }),
      });
      setLastRun(res);
    } catch (err) {
      setError(errorMessage(err));
    }
  }

  return (
    <section>
      <header className="page-heading">
        <div>
          <p className="eyebrow">Verification & Portability</p>
          <h1>Test Lab & Incident Capsules</h1>
          <p>Approve declarative assertions and verify synthetic broken vs fixed fixtures.</p>
        </div>
        <button type="button" className="secondary" onClick={() => { specs.refresh(); capsules.refresh(); }}>
          Refresh
        </button>
      </header>

      {error && <ErrorNotice error={error} />}
      {specs.loading && <p role="status">Loading test specifications…</p>}
      {specs.error && <ErrorNotice error={specs.error} retry={specs.refresh} />}

      {specs.data && (specs.data.length ? (
        <div className="table-wrap">
          <table>
            <caption className="sr-only">Assertion specifications</caption>
            <thead>
              <tr>
                <th scope="col">Title</th>
                <th scope="col">Approval</th>
                <th scope="col">Created</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {specs.data.map((s) => (
                <tr key={s.id}>
                  <td><strong>{s.title}</strong><div className="mono subtle">{s.id.slice(0, 8)}</div></td>
                  <td>{s.approvedBy ? <Status value="PASS" /> : <Status value="UNKNOWN" />} {s.approvedBy ?? 'Unapproved'}</td>
                  <td>{date(s.createdAt)}</td>
                  <td className="actions">
                    {!s.approvedAt && (
                      <button type="button" className="secondary" onClick={() => approveSpec(s.id)}>Approve</button>
                    )}
                    <button type="button" className="secondary" disabled={!s.approvedAt} onClick={() => runFixture(s.id, true)}>
                      Run broken fixture
                    </button>
                    <button type="button" disabled={!s.approvedAt} onClick={() => runFixture(s.id, false)}>
                      Run fixed fixture
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty title="No regression specifications yet">
          Create a typed HTTP or agent-run assertion spec below.
        </Empty>
      ))}

      {lastRun != null && (
        <div className="panel">
          <h2>Latest assertion run</h2>
          <pre>{JSON.stringify(lastRun, null, 2)}</pre>
        </div>
      )}

      <form className="panel narrow" onSubmit={createSpec}>
        <h2>Create declarative assertion spec</h2>
        <label htmlFor="spec-title">Title</label>
        <input id="spec-title" name="title" required maxLength={200} placeholder="Prevent refund retry storm" />
        <label htmlFor="spec-json">Assertions JSON</label>
        <textarea
          id="spec-json"
          name="assertionsJson"
          rows={5}
          defaultValue={'[{"type":"MAX_TOOL_CALLS","params":{"tool":"refund","limit":2}},{"type":"RUN_STATUS","params":{"expected":"SUCCEEDED"}}]'}
        />
        <button disabled={saving}>Create spec</button>
      </form>

      {capsules.data && capsules.data.length > 0 && (
        <div className="panel">
          <h2>Exported sanitized capsules</h2>
          {capsules.data.map((c) => (
            <div key={c.id} className="notice">
              <div className="mono">Capsule {c.id.slice(0, 8)} · SHA-256: {c.sha256Digest}</div>
              <pre>{JSON.stringify(c.document, null, 2)}</pre>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
