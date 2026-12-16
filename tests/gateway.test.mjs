import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FLOWS, EXCEPTIONS, isDeclaredUrl, extractIp } from '../src/flows.js';
import { shieldedRequest, getLog } from '../src/gateway.js';
import { buildReport, proofFromLog } from '../src/report.js';

test('registry declares 5 flows, 4 configured, 2 exceptions', () => {
  assert.equal(FLOWS.length, 5);
  assert.equal(FLOWS.filter((f) => !f.notConfigured).length, 4);
  assert.equal(EXCEPTIONS.length, 2);
  assert.ok(FLOWS.every((f) => f.route === 'mixnet'));
});

test('declared URL check matches flow hosts only', () => {
  assert.equal(isDeclaredUrl('https://api.ipify.org?format=json'), true);
  assert.equal(isDeclaredUrl('https://icanhazip.com/'), true);
  assert.equal(isDeclaredUrl('https://checkip.amazonaws.com/'), true);
  assert.equal(isDeclaredUrl('https://example.com/'), false);
  assert.equal(isDeclaredUrl('not a url'), false);
});

test('F4 declares fallback chain, extractIp only accepts real IPs', () => {
  const f4 = FLOWS.find((f) => f.id === 'F4');
  assert.equal(f4.endpoints.length, 6);
  assert.equal(f4.url, f4.endpoints[0].url);
  assert.equal(f4.attemptTimeoutMs.shielded, 26000);
  assert.equal(extractIp('85.17.180.103\n'), '85.17.180.103');
  assert.equal(extractIp({ ip: '85.17.180.103' }), '85.17.180.103');
  assert.equal(extractIp({ origin: '85.17.180.103, 10.0.0.1' }), '85.17.180.103');
  assert.equal(extractIp({ ipString: '85.17.180.103' }), '85.17.180.103');
  assert.equal(extractIp('fl=1\nh=www.cloudflare.com\nip=85.17.180.103\nts=1'), '85.17.180.103');
  assert.equal(extractIp('<!DOCTYPE html>Just a moment...'), null);
  assert.equal(extractIp('999.1.1.1'), null);
  assert.equal(extractIp(null), null);
});

test('undeclared flow is refused by policy', async () => {
  await assert.rejects(() => shieldedRequest('F99'), /Undeclared flow/);
});

test('F3 not-configured is honest, logged, no network', async () => {
  const { entry, data } = await shieldedRequest('F3');
  assert.equal(entry.status, 'not-configured');
  assert.equal(data, null);
  assert.ok(getLog().some((e) => e.flowId === 'F3'));
});

test('report coverage excludes F3 openly', () => {
  const r = buildReport();
  assert.equal(r.coverage.declaredFlows, 5);
  assert.equal(r.coverage.configuredFlows, 4);
  assert.match(r.coverage.note, /not configured/);
  assert.match(r.enforcement.limits, /entry gateway/);
});

import { TUNNEL_COPY } from '../src/gateway.js';

test('tunnel microcopy states shielding honestly per state', () => {
  assert.equal(TUNNEL_COPY.idle, 'Tunnel idle · no request is using Nym');
  assert.equal(TUNNEL_COPY.connecting, 'Connecting to Nym · shielded request not sent yet');
  assert.equal(TUNNEL_COPY.ready, 'Nym route ready · next request will be shielded');
  assert.equal(TUNNEL_COPY.failed, 'Nym connection failed · request not shielded. Retry or choose clearnet');
});

test('report counts declared/configured/verified separately', () => {
  const r = buildReport();
  assert.equal(r.coverage.declaredFlows, 5);
  assert.equal(r.coverage.configuredFlows, 4);
  assert.equal(r.coverage.verifiedFlows, 0);
  assert.ok(r.flows.every((f) => f.verified === false));
  assert.ok(r.flows.every((f) => 'lastShieldedMs' in f && 'purpose' in f));
});

test('proof derives from shared log: Leak Audit success is proof', () => {
  // Regression (Today): Proof said "No proof yet" above a Flow log with
  // successful F4 runs because only Console tasks updated it.
  const empty = proofFromLog([]);
  assert.equal(empty.hasProof, false);
  const leakOnly = proofFromLog([
    { kind: 'flow', flowId: 'F4', route: 'clearnet', status: 'ok', latencyMs: 400 },
    { kind: 'flow', flowId: 'F4', route: 'shielded', status: 'ok', latencyMs: 19300 },
  ]);
  assert.equal(leakOnly.hasProof, true);
  assert.equal(leakOnly.verifiedShieldedFlows, 1);
  assert.deepEqual(leakOnly.verifiedFlowIds, ['F4']);
  assert.equal(leakOnly.latestFailed, false);
  const failed = proofFromLog([
    { kind: 'flow', flowId: 'F4', route: 'shielded', status: 'failed', latencyMs: 24000 },
  ]);
  assert.equal(failed.hasProof, true);
  assert.equal(failed.verifiedShieldedFlows, 0);
  assert.equal(failed.latestFailed, true);
});

test('report pending keeps F5, bypass and F3 visible; narrow claim', () => {
  const r = buildReport();
  const ids = r.pending.map((p) => p.id);
  assert.ok(ids.includes('F5'));
  assert.ok(ids.includes('bypass'));
  assert.ok(ids.includes('F3'));
  assert.match(r.claim, /do not prove every possible request is leak-free/);
  assert.ok(r.flows.every((f) => 'lastObserved' in f && Array.isArray(f.observations)));
});
