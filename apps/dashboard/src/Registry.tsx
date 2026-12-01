import { useState, type FormEvent } from 'react';
import { errorMessage, list, project, request, segment, service } from './api';
import { Empty, ErrorNotice, useResource } from './components';
export function Projects({onCreated}:{onCreated:(id:string)=>void}) {
  const [error,setError] = useState(''); const [saving,setSaving] = useState(false);
  async function submit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault(); const form=event.currentTarget; const name=String(new FormData(form).get('name')).trim();
    setSaving(true); setError('');
    try { const created=project(await request('/api/v1/projects',{method:'POST',body:JSON.stringify({name})})); form.reset(); onCreated(created.id); }
    catch(error) {setError(errorMessage(error));} finally {setSaving(false);}
  }
  return <section><header className="page-heading"><div><p className="eyebrow">Workspace setup</p><h1>Create a project</h1><p>Keep services, incidents and evidence within an authorized project.</p></div></header><form className="panel narrow" onSubmit={submit}><h2>Project details</h2><label htmlFor="project-name">Project name</label><input id="project-name" name="name" required maxLength={120} autoComplete="off" placeholder="Payments platform"/><p className="hint">Choose a recognizable name. Access is enforced by the server.</p>{error && <ErrorNotice error={error}/>}<button disabled={saving}>{saving?'Creating…':'Create project'}</button></form></section>;
}
export function Services({projectId}:{projectId:string}) {
  const base=`/api/v1/projects/${segment(projectId)}/services`;
  const resource=useResource(async signal=>list(await request(base,{signal}),service),[projectId]);
  const [error,setError]=useState(''); const [saving,setSaving]=useState(false);
  async function submit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault(); const form=event.currentTarget; const values=new FormData(form);setSaving(true);setError('');
    try {service(await request(base,{method:'POST',body:JSON.stringify({name:String(values.get('name')).trim(),environment:String(values.get('environment')).trim()})}));form.reset();resource.refresh();}
    catch(error){setError(errorMessage(error));}finally{setSaving(false);}
  }
  return <section><header className="page-heading"><div><p className="eyebrow">Service registry</p><h1>Connected services</h1><p>Register service identity before connecting monitoring sources.</p></div><button className="secondary" onClick={resource.refresh}>Refresh</button></header>
  {resource.loading && <p role="status">Loading services…</p>}{resource.error && <ErrorNotice error={resource.error} retry={resource.refresh}/>}
  {resource.data && (resource.data.length ? <div className="table-wrap"><table><caption className="sr-only">Services in this project</caption><thead><tr><th scope="col">Service</th><th scope="col">Environment</th><th scope="col">Service ID</th></tr></thead><tbody>{resource.data.map(item=><tr key={`${item.id}-${item.environment}`}><td><strong>{item.name}</strong></td><td>{item.environment}</td><td className="mono">{item.id}</td></tr>)}</tbody></table></div>:<Empty title="No services registered">Add your first service below. Registration does not imply that its health has been verified.</Empty>)}
  <form className="panel narrow" onSubmit={submit}><h2>Register a service</h2><label htmlFor="service-name">Service name</label><input id="service-name" name="name" required maxLength={120} placeholder="settlement-api"/><label htmlFor="environment">Environment</label><input id="environment" name="environment" required maxLength={64} pattern="[A-Za-z0-9._-]+" placeholder="staging"/><p className="hint">Use a stable environment identifier, such as staging or production.</p>{error && <ErrorNotice error={error}/>}<button disabled={saving}>{saving?'Registering…':'Register service'}</button></form></section>;
}
