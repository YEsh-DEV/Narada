export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}
export type Project = { id: string; name: string };
export type Service = Project & { environment: string };
export type Incident = { id: string; title: string; status: string; severity: string; serviceId: string; environment: string; firstSeen: string; lastSeen: string; occurrenceCount: number };
export type Job = { id: string; state: string; result?: unknown };
export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('The server returned an invalid response.');
  return value as Record<string, unknown>;
}
export function string(value: unknown): string {
  if (typeof value !== 'string' || value.length > 16_384) throw new Error('The server returned an invalid response.');
  return value;
}
export function project(value: unknown): Project { const x = object(value); return { id: string(x.id), name: string(x.name) }; }
export function service(value: unknown): Service { const x = object(value); return {...project(x), environment: string(x.environment)}; }
export function incident(value: unknown): Incident {
  const x = object(value);
  if (!Number.isSafeInteger(x.occurrenceCount) || Number(x.occurrenceCount) < 0) throw new Error('Invalid incident count.');
  return {id:string(x.id),title:string(x.title),status:string(x.status),severity:string(x.severity),serviceId:string(x.serviceId),environment:string(x.environment),firstSeen:string(x.firstSeen),lastSeen:string(x.lastSeen),occurrenceCount:Number(x.occurrenceCount)};
}
export function job(value: unknown): Job { const x = object(value); return {id:string(x.id),state:string(x.state),result:x.result}; }
export function list<T>(value: unknown, decode: (v: unknown) => T): T[] {
  if (!Array.isArray(value) || value.length > 500) throw new Error('Invalid list response.');
  return value.map(decode);
}
export async function request(path: string, init: RequestInit = {}): Promise<unknown> {
  if (!path.startsWith('/api/v1/') || path.includes('\\')) throw new Error('Invalid API route.');
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body) headers.set('Content-Type', 'application/json');
  if (init.method && !['GET','HEAD'].includes(init.method.toUpperCase())) {
    const csrf = object(await request('/api/v1/csrf', {signal:init.signal}));
    const name = string(csrf.headerName);
    if (!/^X-[A-Za-z0-9-]+$/.test(name)) throw new Error('Invalid CSRF response.');
    headers.set(name, string(csrf.token));
  }
  const response = await fetch(path, {...init, headers, credentials:'same-origin', redirect:'error'});
  if (!response.ok) {
    const messages: Record<number,string> = {401:'Your session has expired. Sign in again.',403:'You do not have permission for this action.',404:'This resource is unavailable in the selected project.',409:'The resource changed. Refresh and try again.',429:'Request limit reached. Please try again shortly.',503:'This capability is unavailable. Check the server configuration.'};
    throw new ApiError(response.status, messages[response.status] ?? 'The request failed. Check your input or try again.');
  }
  if (response.status === 204) return null;
  const body = await response.text();
  if (body.length > 1_048_576) throw new Error('The response exceeds the dashboard limit.');
  return JSON.parse(body) as unknown;
}
export const segment = (value: string) => encodeURIComponent(value);
export const errorMessage = (error: unknown) => error instanceof Error ? error.message : 'An unexpected error occurred.';
