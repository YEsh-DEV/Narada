import { useEffect, useState } from 'react';
import { errorMessage } from './api';
export function ErrorNotice({error,retry}:{error:string;retry?:()=>void}) { return <div className="notice error" role="alert"><span>{error}</span>{retry && <button type="button" className="secondary" onClick={retry}>Retry</button>}</div>; }
export function Empty({title,children}:{title:string;children:React.ReactNode}) { return <div className="empty"><h2>{title}</h2><p>{children}</p></div>; }
export function Status({value}:{value:string}) { return <span className={`status status-${value.toLowerCase().replace(/[^a-z_]/g,'')}`}>{value.replaceAll('_',' ')}</span>; }
export function useResource<T>(load:(signal:AbortSignal)=>Promise<T>, dependencies:unknown[]) {
  const [data,setData] = useState<T|null>(null);
  const [error,setError] = useState('');
  const [loading,setLoading] = useState(true);
  const [revision,setRevision] = useState(0);
  useEffect(()=>{
    const controller = new AbortController();
    setData(null); setLoading(true); setError('');
    load(controller.signal).then(value=>{if(!controller.signal.aborted) setData(value);}).catch(error=>{if(!controller.signal.aborted) setError(errorMessage(error));}).finally(()=>{if(!controller.signal.aborted) setLoading(false);});
    return ()=>controller.abort();
  }, [...dependencies,revision]);
  return {data,error,loading,refresh:()=>setRevision(value=>value+1)};
}
export const date = (value:string) => {const parsed = new Date(value); return Number.isNaN(parsed.valueOf()) ? 'Unknown' : parsed.toLocaleString();};
