import { useState, type FormEvent } from 'react';
import { errorMessage, incident, list, object, project, request, segment, service, string, type Project } from './api';
import { ErrorNotice, useResource } from './components';
import { Connections } from './Connections';
import { IncidentDetail, Incidents } from './Incidents';
import { Projects, Services } from './Registry';
import { Settings } from './Settings';
import { TestLab } from './TestLab';

type Section = 'overview' | 'services' | 'connections' | 'incidents' | 'testlab' | 'settings' | 'setup';

export function App() {
  const session = useResource(async (signal) => {
    const raw = object(await request('/api/v1/session', { signal }));
    return string(raw.username);
  }, []);

  if (session.loading) {
    return <main className="auth-page"><p role="status">Checking session…</p></main>;
  }

  if (session.error || !session.data) {
    return <LoginView onSuccess={session.refresh} />;
  }

  return <Workspace username={session.data} onLogout={session.refresh} />;
}

function LoginView({ onSuccess }: { onSuccess: () => void }) {
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    setSubmitting(true);
    setError('');
    try {
      await request('/api/v1/login', {
        method: 'POST',
        body: JSON.stringify({
          username: String(values.get('username') ?? '').trim(),
          password: String(values.get('password') ?? ''),
        }),
      });
      onSuccess();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-page">
      <form className="panel narrow" onSubmit={submit}>
        <p className="eyebrow">AgentLens Workstation</p>
        <h1>Sign in</h1>
        <p className="hint">Self-hosted incident investigation control plane.</p>
        <label htmlFor="login-user">Username</label>
        <input id="login-user" name="username" required maxLength={80} autoComplete="username" />
        <label htmlFor="login-pass">Password</label>
        <input id="login-pass" name="password" type="password" required maxLength={72} autoComplete="current-password" />
        {error && <ErrorNotice error={error} />}
        <div className="actions">
          <button disabled={submitting}>{submitting ? 'Signing in…' : 'Sign in'}</button>
        </div>
      </form>
    </main>
  );
}

function Overview({ activeProject }: { activeProject: Project }) {
  const base = `/api/v1/projects/${segment(activeProject.id)}`;
  const services = useResource(async (signal) => list(await request(`${base}/services`, { signal }), service), [activeProject.id]);
  const incidents = useResource(async (signal) => {
    const raw = object(await request(`${base}/incidents?limit=50`, { signal }));
    return list(raw.items, incident);
  }, [activeProject.id]);

  const openIncidents = incidents.data?.filter((i) => i.status !== 'RESOLVED').length ?? 0;

  return (
    <section>
      <header className="page-heading">
        <div>
          <p className="eyebrow">Project overview</p>
          <h1>{activeProject.name}</h1>
          <p className="mono subtle">{activeProject.id}</p>
        </div>
      </header>
      {(services.error || incidents.error) && (
        <ErrorNotice error={services.error || incidents.error} retry={() => { services.refresh(); incidents.refresh(); }} />
      )}
      <dl className="facts">
        <div>
          <dt>Registered services</dt>
          <dd>{services.loading ? 'Loading…' : (services.data?.length ?? 0)}</dd>
        </div>
        <div>
          <dt>Active incidents</dt>
          <dd>{incidents.loading ? 'Loading…' : openIncidents}</dd>
        </div>
        <div>
          <dt>Total incidents (page)</dt>
          <dd>{incidents.loading ? 'Loading…' : (incidents.data?.length ?? 0)}</dd>
        </div>
      </dl>
      <div className="notice">
        <strong>Deterministic monitoring first.</strong>
        <p>Service health probes, rule evaluation, evidence inspection, and regression assertions work even when no LLM is configured.</p>
      </div>
    </section>
  );
}

function Workspace({ username, onLogout }: { username: string; onLogout: () => void }) {
  const projects = useResource(async (signal) => list(await request('/api/v1/projects', { signal }), project), []);
  const [selectedProjectId, setSelectedProjectId] = useState('');
  const [section, setSection] = useState<Section>('overview');
  const [openIncidentId, setOpenIncidentId] = useState('');

  const activeProject: Project | undefined =
    projects.data?.find((p) => p.id === selectedProjectId) ?? projects.data?.[0];

  async function logout() {
    try {
      await request('/api/v1/logout', { method: 'POST' });
    } finally {
      onLogout();
    }
  }

  return (
    <div className="shell">
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="brand">
          AgentLens
          <small>V1 Control Plane</small>
        </div>
        <nav className="nav">
          <button type="button" aria-current={section === 'overview' ? 'page' : undefined} onClick={() => { setSection('overview'); setOpenIncidentId(''); }}>Overview</button>
          <button type="button" aria-current={section === 'services' ? 'page' : undefined} onClick={() => { setSection('services'); setOpenIncidentId(''); }}>Services</button>
          <button type="button" aria-current={section === 'connections' ? 'page' : undefined} onClick={() => { setSection('connections'); setOpenIncidentId(''); }}>Connections</button>
          <button type="button" aria-current={section === 'incidents' ? 'page' : undefined} onClick={() => { setSection('incidents'); setOpenIncidentId(''); }}>Incidents</button>
          <button type="button" aria-current={section === 'testlab' ? 'page' : undefined} onClick={() => { setSection('testlab'); setOpenIncidentId(''); }}>Test Lab</button>
          <button type="button" aria-current={section === 'settings' ? 'page' : undefined} onClick={() => { setSection('settings'); setOpenIncidentId(''); }}>Settings & Audit</button>
          <button type="button" aria-current={section === 'setup' ? 'page' : undefined} onClick={() => { setSection('setup'); setOpenIncidentId(''); }}>Projects</button>
        </nav>
        <div className="sidebar-footer">
          <span className="mono">{username}</span>
          <button type="button" className="secondary" onClick={logout}>Sign out</button>
        </div>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <label htmlFor="project-select">
            Project
            <select
              id="project-select"
              value={activeProject?.id ?? ''}
              onChange={(e) => { setSelectedProjectId(e.target.value); setOpenIncidentId(''); }}
              disabled={!projects.data?.length}
            >
              {!projects.data?.length ? <option value="">No projects</option> : projects.data.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </label>
          <button type="button" className="secondary" onClick={projects.refresh}>Refresh projects</button>
        </header>
        <main className="main">
          {projects.loading && <p role="status">Loading projects…</p>}
          {projects.error && <ErrorNotice error={projects.error} retry={projects.refresh} />}
          {!projects.loading && !projects.error && (
            section === 'setup' || !activeProject ? (
              <Projects onCreated={(id) => { setSelectedProjectId(id); setSection('services'); projects.refresh(); }} />
            ) : section === 'overview' ? (
              <Overview activeProject={activeProject} />
            ) : section === 'services' ? (
              <Services projectId={activeProject.id} />
            ) : section === 'connections' ? (
              <Connections projectId={activeProject.id} />
            ) : section === 'testlab' ? (
              <TestLab projectId={activeProject.id} />
            ) : section === 'settings' ? (
              <Settings projectId={activeProject.id} />
            ) : openIncidentId ? (
              <IncidentDetail projectId={activeProject.id} incidentId={openIncidentId} onBack={() => setOpenIncidentId('')} />
            ) : (
              <Incidents projectId={activeProject.id} onOpen={(id) => setOpenIncidentId(id)} />
            )
          )}
        </main>
      </div>
    </div>
  );
}
