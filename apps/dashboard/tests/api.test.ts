import assert from 'node:assert/strict';
import test from 'node:test';
import { incident, project, request, segment, service } from '../src/api.ts';

test('api decoders enforce types and reject malformed payloads', () => {
  const p = project({ id: '11111111-1111-1111-1111-111111111111', name: 'PayCore' });
  assert.equal(p.name, 'PayCore');

  const s = service({ ...p, environment: 'staging' });
  assert.equal(s.environment, 'staging');

  const inc = incident({
    id: '22222222-2222-2222-2222-222222222222',
    title: 'HTTP 500',
    status: 'OPEN',
    severity: 'CRITICAL',
    serviceId: p.id,
    environment: 'staging',
    firstSeen: '2026-12-01T10:00:00Z',
    lastSeen: '2026-12-01T10:05:00Z',
    occurrenceCount: 3,
  });
  assert.equal(inc.occurrenceCount, 3);

  assert.throws(() => incident({ ...inc, occurrenceCount: -1 }));
  assert.throws(() => project(null));
});

test('request rejects non-api routes and encodes path segments', async () => {
  await assert.rejects(() => request('https://evil.example/steal'), /Invalid API route/);
  assert.equal(segment('a/b c'), 'a%2Fb%20c');
});
