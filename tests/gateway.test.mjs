import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FLOWS, EXCEPTIONS, isDeclaredUrl } from '../src/flows.js';
import { shieldedRequest, getLog } from '../src/gateway.js';
import { buildReport } from '../src/report.js';

test('registry declares 5 flows, 4 configured, 2 exceptions', () => {
  assert.equal(FLOWS.length, 5);
  assert.equal(FLOWS.filter((f) => !f.notConfigured).length, 4);
  assert.equal(EXCEPTIONS.length, 2);
  assert.ok(FLOWS.every((f) => f.route === 'mixnet'));
});

test('declared URL check matches flow hosts only', () => {
  assert.equal(isDeclaredUrl('https://api.ipify.org?format=json'), true);
  assert.equal(isDeclaredUrl('https://example.com/'), false);
  assert.equal(isDeclaredUrl('not a url'), false);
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
