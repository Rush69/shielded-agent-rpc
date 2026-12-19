import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FLOWS, EXCEPTIONS, isDeclaredUrl, extractIp } from '../src/flows.js';
import { shieldedRequest, getLog, withAttemptCap, installLeakGuard } from '../src/gateway.js';
import { createHash } from 'node:crypto';
import { buildReport, proofFromLog, flowStatusFromLog, isFailureStatus } from '../src/report.js';
import { judgeChecklist, entriesLatencyMs } from '../src/judge.js';
import { RECORDED_EVIDENCE, canonicalRecordedJson } from '../src/recorded.js';

test('registry declares 5 flows, 5 configured, 2 exceptions', () => {
  assert.equal(FLOWS.length, 5);
  assert.equal(FLOWS.filter((f) => !f.notConfigured).length, 5);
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

test('F3 configured keyless, validate only real chat text', async () => {
  const f3 = FLOWS.find((f) => f.id === 'F3');
  assert.equal(f3.url, 'https://ai-gateway.kilo.ai/api/v1/chat/completions');
  assert.equal(isDeclaredUrl(f3.url), true);
  assert.equal(f3.validate({ choices: [{ message: { content: 'ok' } }] }), true);
  assert.equal(f3.validate({ error: 'nope' }), false);
  // Clearnet baseline never sends the LLM prompt.
  const { runFlow: rf } = await import('../src/agent.js');
  const r = await rf('F3', { mode: 'clearnet', context: { blockNumber: 1 } });
  assert.equal(r.llm, null);
  assert.match(r.llmSkipped, /shielded-only/);
  assert.equal(r.entries.length, 0);
});

test('report coverage: all 5 configured incl F3', () => {
  const r = buildReport();
  assert.equal(r.coverage.declaredFlows, 5);
  assert.equal(r.coverage.configuredFlows, 5);
  assert.match(r.coverage.note, /All 5 declared flows are configured/);
  assert.match(r.enforcement.limits, /entry gateway/);
});

import { TUNNEL_COPY } from '../src/gateway.js';

test('tunnel microcopy states shielding honestly per state', () => {
  assert.equal(TUNNEL_COPY.idle, 'Tunnel idle · no request is using Nym');
  assert.equal(TUNNEL_COPY.connecting, 'Connecting to Nym · shielded request not sent yet');
  assert.equal(TUNNEL_COPY.ready, 'Nym route ready · next request will be shielded');
  assert.match(TUNNEL_COPY.failed, /no clearnet fallback/);
  assert.match(TUNNEL_COPY.degraded, /degraded.*no clearnet fallback/);
  assert.match(TUNNEL_COPY.recovering, /Recovering.*no clearnet fallback/);
});

test('report counts declared/configured/verified separately', () => {
  const r = buildReport();
  assert.equal(r.coverage.declaredFlows, 5);
  assert.equal(r.coverage.configuredFlows, 5);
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

import { extractBnbUsd } from '../src/flows.js';

test('F1/F2/F5 declare fallback chains, 26s cap, retry-on-timeout, validate', () => {
  const byId = Object.fromEntries(FLOWS.map((f) => [f.id, f]));
  assert.equal(byId.F1.endpoints.length, 4);
  assert.equal(byId.F2.endpoints.length, 3);
  assert.equal(byId.F5.endpoints.length, 4);
  // Publicnode first for F1/F5: only keyless endpoint verified
  // serving eth_getLogs; 443 bnbchain host second (phone clearnet
  // baseline Failed to fetch on every :8545/publicnode attempt).
  assert.equal(byId.F1.endpoints[0].host, 'bsc-testnet-rpc.publicnode.com');
  assert.equal(byId.F5.endpoints[0].host, 'bsc-testnet-rpc.publicnode.com');
  assert.equal(byId.F5.endpoints[1].host, 'bsc-testnet.bnbchain.org');
  assert.equal(isDeclaredUrl('https://bsc-testnet.bnbchain.org'), true);
  for (const id of ['F1', 'F2', 'F5']) {
    assert.equal(byId[id].attemptTimeoutMs.shielded, 26000, id);
    assert.equal(byId[id].retryOnceOnTimeout, true, id);
    assert.equal(byId[id].url, byId[id].endpoints[0].url, id);
    assert.equal(typeof byId[id].validate, 'function', id);
  }
  assert.equal(isDeclaredUrl('https://bsc-testnet-rpc.publicnode.com'), true);
  assert.equal(isDeclaredUrl('https://api.coinbase.com/v2/prices/BNB-USD/spot'), true);
  assert.equal(isDeclaredUrl('https://api.etherscan.io/v2/api?chainid=97'), false);
  assert.equal(isDeclaredUrl('https://api-testnet.bscscan.com/api'), false);
});

test('extractBnbUsd normalizes provider shapes, rejects junk', () => {
  assert.equal(extractBnbUsd({ binancecoin: { usd: 429.89 } }), 429.89);
  assert.equal(extractBnbUsd({ data: { amount: '430.22' } }), 430.22);
  assert.equal(extractBnbUsd({ result: { BNBUSD: { c: ['429.39000', '0.01'] } } }), 429.39);
  assert.equal(extractBnbUsd({ status: '0', result: 'NOTOK' }), null);
  assert.equal(extractBnbUsd(null), null);
  const byId = Object.fromEntries(FLOWS.map((f) => [f.id, f]));
  assert.equal(byId.F1.validate({ result: '0x8de3508' }), true);
  assert.equal(byId.F1.validate({ error: { code: -32000 } }), false);
  // F5 eth_getLogs: JSON-RPC error bodies (bnbchain -32005 limit
  // exceeded) must never verify; hex head + log array must.
  assert.equal(byId.F5.validate({ error: { code: -32005, message: 'limit exceeded' } }), false);
  assert.equal(byId.F5.validate({ status: '0', message: 'NOTOK', result: 'deprecated' }), false);
  assert.equal(byId.F5.validate({ result: '0x8de6659' }), true);
  assert.equal(byId.F5.validate({ result: [] }), true);
  assert.equal(byId.F5.validate({ result: [{ blockNumber: '0x8de6659', address: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd' }] }), true);
  assert.equal(byId.F5.validate({ result: [{ nope: 1 }] }), false);
  assert.match(byId.F5.name, /BNB Chain event log query \(testnet 20 blocks \/ mainnet 5 blocks\)/);
  assert.match(byId.F5.purpose, /executed via Nym mixnet/);
  assert.match(byId.F5.purpose, /latest 20 blocks on testnet \/ 5 blocks on mainnet/);
  assert.match(byId.F5.purpose, /VERIFIED .* only after a successful mixnet eth_getLogs/);
  assert.match(byId.F5.purpose, /not an explorer/);
});

test('fallback chain: timeout on first endpoint, second succeeds, both logged', async () => {
  const orig = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls === 1) throw new Error('operation timed out');
    return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x123' }) };
  };
  try {
    const before = getLog().length;
    const { entry, data } = await shieldedRequest('F1', { mode: 'clearnet' });
    assert.equal(entry.status, 'ok');
    assert.match(entry.detail, /attempt 2\/4/);
    assert.equal(data.result, '0x123');
    const added = getLog().slice(before);
    assert.equal(added.length, 2);
    assert.equal(added[0].status, 'failed');
    assert.match(added[0].detail, /attempt 1\/4.*timed out/);
  } finally { globalThis.fetch = orig; }
});

test('retry once after whole chain times out; invalid body never ok', async () => {
  const orig = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls <= 4) throw new Error('operation timed out');
    return { ok: true, status: 200, text: async () => JSON.stringify({ result: '0xabc' }) };
  };
  try {
    const { entry } = await shieldedRequest('F1', { mode: 'clearnet' });
    assert.equal(calls, 5);
    assert.equal(entry.status, 'ok');
    assert.match(entry.detail, /retry after timeout/);
  } finally { globalThis.fetch = orig; }

  globalThis.fetch = async () => ({
    ok: true, status: 200,
    text: async () => JSON.stringify({ status: '0', message: 'NOTOK', result: 'deprecated V1' }),
  });
  try {
    const { entry, data } = await shieldedRequest('F5', { mode: 'clearnet' });
    assert.equal(entry.status, 'invalid-response');
    assert.equal(data, null);
  } finally { globalThis.fetch = orig; }
});

test('clearnet Failed to fetch on whole chain retries first endpoint once', async () => {
  // Regression phone 2026-12-16 20:55: F5 clearnet baseline
  // 'Failed to fetch' on every endpoint in <1s although CSP
  // allowlisted the hosts and CORS * verified from VM.
  const orig = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls <= 4) throw new TypeError('Failed to fetch');
    return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x64' }) };
  };
  try {
    const { entry, data } = await shieldedRequest('F5', { mode: 'clearnet' });
    assert.equal(calls, 5);
    assert.equal(entry.status, 'ok');
    assert.match(entry.detail, /publicnode.*retry after network error/);
    assert.equal(data.result, '0x64');
  } finally { globalThis.fetch = orig; }
});

test('F4 retry-on-timeout: whole chain times out, retry succeeds, all logged', async () => {
  // Regression phone 2026-12-16 17:10: F1/F2 ok, then all six F4
  // endpoints timed out on the same tunnel (exit died mid-session)
  // and F4 was the only configured flow without a rebuild retry.
  const f4 = FLOWS.find((f) => f.id === 'F4');
  assert.equal(f4.retryOnceOnTimeout, true);
  const orig = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls <= 6) throw new Error('operation timed out');
    return { ok: true, status: 200, text: async () => '85.17.180.103\n' };
  };
  try {
    const before = getLog().length;
    const { entry, data } = await shieldedRequest('F4', { mode: 'clearnet' });
    assert.equal(calls, 7);
    assert.equal(entry.status, 'ok');
    assert.match(entry.detail, /retry after timeout/);
    assert.equal(extractIp(data), '85.17.180.103');
    const added = getLog().slice(before);
    assert.equal(added.filter((e) => e.status === 'failed').length, 6);
  } finally { globalThis.fetch = orig; }
});

test('per-attempt cap bounds the wait even if the request ignores AbortSignal', async () => {
  // Regression phone 2026-12-16: cloudflare attempt ran 104.4s
  // despite a 26s AbortSignal cap (mixFetch ignores the signal).
  const started = Date.now();
  await assert.rejects(
    () => withAttemptCap(new Promise(() => {}), 50),
    /signal timed out after 0s \(per-attempt cap enforced in gateway\)/,
  );
  assert.ok(Date.now() - started < 1000);
  // Fast work passes through untouched.
  assert.equal(await withAttemptCap(Promise.resolve('ok'), 1000), 'ok');
});

import { runFlow, summarize } from '../src/agent.js';

test('F5 runFlow anchors range then eth_getLogs, summary shows range+count', async () => {
  const orig = globalThis.fetch;
  const bodies = [];
  globalThis.fetch = async (url, init) => {
    bodies.push(JSON.parse(init.body));
    const result = bodies.length === 1
      ? '0x64' // block 100
      : [{ blockNumber: '0x63', address: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd' },
         { blockNumber: '0x64', address: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd' }];
    return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) };
  };
  try {
    const r = await runFlow('F5', { mode: 'clearnet' });
    assert.equal(bodies[0].method, 'eth_blockNumber');
    assert.equal(bodies[1].method, 'eth_getLogs');
    assert.equal(bodies[1].params[0].fromBlock, '0x51'); // inclusive [81,100] = exactly latest 20 blocks
    assert.equal(bodies[1].params[0].toBlock, '0x64');
    assert.equal(bodies[1].params[0].address, '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd');
    assert.equal(r.logQuery.matchCount, 2);
    assert.equal(r.logQuery.latestLogBlock, 100);
    assert.equal(r.entries.length, 2);
    assert.ok(r.entries.every((e) => e.flowId === 'F5' && e.status === 'ok'));
    const s = summarize('wallet-summary', r, 'shielded');
    assert.match(s, /F5 event log query executed via Nym mixnet \(VERIFIED/);
    assert.match(s, /2 matching WBNB log\(s\) found scanning the latest 20 blocks/);
    assert.match(s, /not the latest matching entries/);
    assert.match(s, /not an explorer/);
  } finally { globalThis.fetch = orig; }
});

test('F5 log-query publicnode-only, range in failure detail; anchor keeps chain', async () => {
  const orig = globalThis.fetch;
  const urls = [];
  globalThis.fetch = async (url, init) => {
    urls.push(String(url));
    const body = JSON.parse(init.body);
    const payload = body.method === 'eth_blockNumber'
      ? { jsonrpc: '2.0', id: 1, result: '0x64' }
      : { jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'limit exceeded' } };
    return { ok: true, status: 200, text: async () => JSON.stringify(payload) };
  };
  try {
    const r = await runFlow('F5', { mode: 'clearnet' });
    assert.equal(r.logQuery, null);
    // anchor 1 + log-query 1: no doomed bnbchain log fallbacks
    assert.equal(urls.length, 2);
    assert.ok(urls.every((u) => u.includes('publicnode.com')));
    const q = r.entries[1];
    assert.equal(q.status, 'invalid-response');
    assert.match(q.detail, /range blocks 81\u2013100 \(20 blocks\)/);
    assert.match(q.detail, /-32005/);
  } finally { globalThis.fetch = orig; }
});

import { ensureTunnel, getTunnelState, getTunnelGeneration, markTunnelDegraded, retryDelayMs, isStaleGeneration } from '../src/gateway.js';
import { isVerifiedEntry } from '../src/report.js';

test('bounded retry jitter stays within caps', () => {
  assert.equal(retryDelayMs(0, () => 0), 500);
  assert.equal(retryDelayMs(1, () => 0), 1000);
  assert.equal(retryDelayMs(2, () => 0), 2000);
  assert.equal(retryDelayMs(9, () => 0), 4000);
  assert.ok(retryDelayMs(9, () => 0.999) < 4500);
  assert.equal(isStaleGeneration(1, 2), true);
  assert.equal(isStaleGeneration(2, 2), false);
});

test('F5 anchor alone never verifies; log-query success does', () => {
  const anchor = { kind: 'flow', flowId: 'F5', route: 'shielded', status: 'ok', evidence: 'anchor', latencyMs: 1 };
  const query = { ...anchor, evidence: 'log-query' };
  assert.equal(isVerifiedEntry(anchor), false);
  assert.equal(isVerifiedEntry(query), true);
  assert.equal(proofFromLog([anchor]).verifiedShieldedFlows, 0);
  assert.equal(proofFromLog([anchor, query]).verifiedShieldedFlows, 1);
});

test('single-flight tunnel, generation guard, degraded, repeatable F1, no clearnet fallback', async () => {
  let setups = 0;
  let behavior = 'ok';
  const setup = async () => {
    setups += 1;
    await new Promise((r) => setTimeout(r, 30));
    return {
      mixFetch: async () => {
        if (behavior === 'timeout') throw new Error('operation timed out');
        return { ok: true, status: 200, text: async () => JSON.stringify({ result: '0x123' }) };
      },
      disconnectMixTunnel: async () => {},
    };
  };
  // Five concurrent connects share ONE setup.
  const rs = await Promise.all(Array.from({ length: 5 }, () => ensureTunnel(null, { setup })));
  assert.ok(rs.every(Boolean));
  assert.equal(setups, 1);
  assert.equal(getTunnelState(), 'ready');
  const gen1 = getTunnelGeneration();

  // Repeatable F1 shielded request, generation-tagged.
  for (let k = 0; k < 2; k += 1) {
    const { entry } = await shieldedRequest('F1', { tunnelSetup: setup });
    assert.equal(entry.status, 'ok');
    assert.equal(entry.route, 'shielded');
    assert.equal(entry.generation, gen1);
  }

  // Timeout on current generation degrades; stale gen cannot.
  assert.equal(markTunnelDegraded(gen1), true);
  assert.equal(getTunnelState(), 'degraded');
  // Concurrent recovery is single-flight too.
  const rec = await Promise.all(Array.from({ length: 5 }, () => ensureTunnel(null, { rebuild: true, setup })));
  assert.ok(rec.every(Boolean));
  assert.equal(setups, 2);
  assert.equal(getTunnelState(), 'ready');
  const gen2 = getTunnelGeneration();
  assert.ok(gen2 > gen1);
  assert.equal(markTunnelDegraded(gen1), false);
  assert.equal(getTunnelState(), 'ready');
  // Stale failure requesting rebuild after recovery: no-op.
  assert.equal(await ensureTunnel(null, { rebuild: true, forGeneration: gen1, setup }), true);
  assert.equal(setups, 2);

  // Whole-chain timeout: bounded retry on fresh tunnel, ends
  // degraded, and never falls back to clearnet.
  behavior = 'timeout';
  const before = getLog().length;
  const { entry, data } = await shieldedRequest('F1', { tunnelSetup: setup });
  assert.equal(entry.status, 'failed');
  assert.equal(data, null);
  assert.equal(getTunnelState(), 'degraded');
  const added = getLog().slice(before).filter((e) => e.kind === 'flow');
  assert.equal(added.length, 5); // 4 endpoints + 1 fresh-tunnel retry
  assert.ok(added.every((e) => e.route === 'shielded'));
});

import { freshMixModuleUrl } from '../src/gateway.js';

test('rebuild uses fresh WASM module instance per setup attempt', async () => {
  // Regression phone 2026-12-16 17:33: generations 9/10 failed in
  // 0.7-0.9s, "setupMixTunnel can only be called once per WASM
  // module instance". Fake SDK modules enforce that rule; the
  // gateway must load a fresh instance for every attempt and cap
  // a hanging disconnect instead of hanging recovery.
  assert.equal(
    freshMixModuleUrl(7, 'https://rush69.github.io/shielded-agent-rpc/assets/index-abc.js'),
    'https://rush69.github.io/shielded-agent-rpc/assets/mix-runtime.js?gen=7',
  );
  const instances = [];
  let failFirstSetup = true;
  const loadModule = async (serial) => {
    const inst = { serial, setups: 0 };
    instances.push(inst);
    return {
      setupMixTunnel: async () => {
        inst.setups += 1;
        if (inst.setups > 1) throw new Error('tunnel already initialised; setupMixTunnel can only be called once per WASM module instance');
        if (failFirstSetup) { failFirstSetup = false; throw new Error('failed to resolve a query to nym API'); }
      },
      mixFetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ result: '0x123' }) }),
      disconnectMixTunnel: () => new Promise(() => {}), // dead exit: hangs
    };
  };
  // Previous test left the route degraded; recovery runs first.
  // Attempt 1 setup fails (API query), attempt 2 must be a NEW
  // instance, not a second setupMixTunnel on the consumed one.
  const started = Date.now();
  assert.equal(await ensureTunnel(null, { rebuild: true, loadModule, disconnectTimeoutMs: 50 }), true);
  assert.ok(Date.now() - started < 5000, 'hanging disconnect was capped');
  assert.equal(getTunnelState(), 'ready');
  assert.equal(instances.length, 2);
  assert.ok(instances.every((i) => i.setups === 1));
  assert.notEqual(instances[0].serial, instances[1].serial);

  // Degrade + rebuild again: another fresh instance, still capped.
  assert.equal(markTunnelDegraded(getTunnelGeneration()), true);
  assert.equal(await ensureTunnel(null, { rebuild: true, loadModule, disconnectTimeoutMs: 50 }), true);
  assert.equal(instances.length, 3);
  assert.ok(instances.every((i) => i.setups === 1));
  assert.equal(getTunnelState(), 'ready');
});



test('recorded evidence is labelled not-live, redacted, never counted verified', () => {
  assert.equal(RECORDED_EVIDENCE.label, 'Recorded, not live');
  assert.ok(RECORDED_EVIDENCE.runs.length >= 3);
  for (const run of RECORDED_EVIDENCE.runs) {
    assert.ok(run.at && run.build && run.flowId && run.route && run.latency && run.result);
    // No full IPv4 anywhere in recorded evidence (redacted).
    assert.ok(!/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(JSON.stringify(run)), run.flowId);
  }
  assert.ok(RECORDED_EVIDENCE.runs.some((r) => r.flowId === 'F4' && /SOURCE IP CHANGED/.test(r.result)));
  // Exported separately; session coverage stays 0 without live runs.
  const report = buildReport();
  assert.equal(report.recordedEvidence.label, 'Recorded, not live');
  assert.equal(report.bypassCheck.status === 'blocked', false);
});

import {
  waitCheckpoint, REASSURANCE_COPY, DECISION_COPY, RETRY_LABEL,
  cancelCopy, cancelledVerdict, failureStage, failureVerdict,
} from '../src/wait-ux.js';
import { armFreshGateway } from '../src/gateway.js';

test('wait checkpoints: reassure at 12s, decision at 25s', () => {
  assert.equal(waitCheckpoint(0), 'none');
  assert.equal(waitCheckpoint(11999), 'none');
  assert.equal(waitCheckpoint(12000), 'reassure');
  assert.equal(waitCheckpoint(24999), 'reassure');
  assert.equal(waitCheckpoint(25000), 'decision');
  assert.equal(waitCheckpoint(177000), 'decision');
  assert.match(REASSURANCE_COPY, /Nothing has been sent directly/);
  assert.match(DECISION_COPY, /recorded proof \(labelled, not live\)/);
  assert.match(DECISION_COPY, /keeps\s+going|keeps going/);
});

test('failure verdict: outcome + stage + no clearnet fallback', () => {
  const connect = failureVerdict({ route: 'shielded', detail: 'host (attempt 1/3): Nym tunnel unavailable — shielded request not sent' });
  assert.match(connect, /Outcome: not verified/);
  assert.match(connect, /Stage: Step 2 of 3 · Connecting/);
  assert.match(connect, /never left this page/);
  assert.match(connect, /No clearnet fallback was used/);
  const timeout = failureVerdict({ route: 'shielded', detail: 'icanhazip.com (attempt 1/6): operation timed out' });
  assert.match(timeout, /Stage: Step 3 of 3 · Sending through Nym/);
  assert.doesNotMatch(timeout, /never left this page/);
  assert.equal(failureStage('Generation 8: insufficient valid nodes in topology').sent, false);
  const baseline = failureVerdict({ route: 'clearnet', detail: 'icanhazip.com: failed' });
  assert.match(baseline, /labelled/);
  assert.doesNotMatch(baseline, /No clearnet fallback/);
});

test('cancel copy is honest about runtime cache; retry is fresh gateway', () => {
  assert.match(cancelCopy(true), /stays cached/);
  assert.match(cancelCopy(true), /should not download it again/);
  assert.match(cancelCopy(false), /may not be\s+fully cached/);
  assert.match(cancelledVerdict(true), /nothing was sent directly/);
  assert.equal(RETRY_LABEL, 'Retry shielded — fresh gateway');
});

test('armFreshGateway rebuilds once on next shielded request, then consumed', async () => {
  let setups = 0;
  const setup = async () => {
    setups += 1;
    return {
      mixFetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ result: '0x1' }) }),
      disconnectMixTunnel: async () => {},
    };
  };
  // Tunnel is ready from earlier tests; armed retry must still rebuild.
  armFreshGateway();
  const first = await shieldedRequest('F1', { tunnelSetup: setup });
  assert.equal(first.entry.status, 'ok');
  assert.equal(setups, 1);
  // Consumed: the next request reuses the fresh tunnel, no rebuild.
  const second = await shieldedRequest('F1', { tunnelSetup: setup });
  assert.equal(second.entry.status, 'ok');
  assert.equal(setups, 1);
});

test('judge checklist PASS only when IP diff, F1/F2/F5 and bypass all pass', () => {
  const flows = ['F1', 'F2', 'F5'].map((id) => ({
    id, label: id, shieldedOk: true, attempted: true,
    clearnetMs: 200, shieldedMs: 5200, result: 'ok via Nym',
  }));
  const check = judgeChecklist({
    source: 'live', ip: { clear: '1.2.3.4', shielded: '5.6.7.8' },
    flows, bypass: { status: 'blocked' },
  });
  assert.equal(check.verdict, 'PASS');
  assert.equal(check.passed, 5);
  assert.equal(check.latencyRows[0].overhead, '+5.0s');
});

test('judge checklist keeps failed/missing items pending, never PASS', () => {
  const check = judgeChecklist({
    source: 'live', ip: { clear: '1.2.3.4', shielded: null },
    flows: [{ id: 'F1', label: 'Chain', shieldedOk: true, attempted: true, clearnetMs: 100, shieldedMs: 1100 }],
    bypass: { status: 'failed-unproven' },
  });
  assert.equal(check.verdict, 'PARTIAL');
  assert.match(check.headline, /Pending:/);
  assert.match(check.headline, /Judge checklist items passed in this run \(checklist items = IP diff \+ F1\/F2\/F5 \+ CSP bypass, not the F1–F5 flow count\)/);
  assert.match(check.headline, /Direct fetch to unapproved host denied/);
  assert.equal(check.items.find((i) => i.id === 'flow-F5').status, 'pending');
  assert.equal(check.latencyRows[2].shielded, '—');
});

test('recorded checklist uses same template and cannot claim live PASS', () => {
  const check = judgeChecklist(RECORDED_EVIDENCE.judge);
  assert.equal(check.source, 'recorded');
  // Recorded 22:41 run passed all five; headline must still say
  // not-live and never claim live verification.
  assert.equal(check.verdict, 'PASS');
  assert.equal(check.passed, 5);
  assert.match(check.headline, /RECORDED JUDGE CHECKLIST \(not live\) PASS/);
  assert.doesNotMatch(check.headline, /live this session/);
  assert.equal(check.items.find((i) => i.id === 'ip-diff').status, 'pass');
  assert.equal(check.items.find((i) => i.id === 'flow-F5').status, 'pass');
  assert.equal(check.items.find((i) => i.id === 'bypass').status, 'pass');
  assert.equal(entriesLatencyMs([{ latencyMs: 100 }, { latencyMs: 250 }]), 350);
  assert.equal(entriesLatencyMs([]), null);
});

test('cancel during tunnel setup stops waiting immediately, sends nothing', async () => {
  // Regression phone 2026-12-16 21:23: Cancel during Judge demo
  // Step 2 looked dead — ensureTunnel ignored the abort signal
  // and the caller waited out the setup. Setup hangs 600ms here;
  // cancelling at ~30ms must return cancelled fast, and the
  // background single-flight setup may still finish ready.
  let mixCalls = 0;
  const setup = async () => {
    await new Promise((r) => setTimeout(r, 600));
    return {
      mixFetch: async () => {
        mixCalls += 1;
        return { ok: true, status: 200, text: async () => JSON.stringify({ result: '0x1' }) };
      },
      disconnectMixTunnel: async () => {},
    };
  };
  armFreshGateway(); // force a rebuild so setup actually runs
  const ctl = new AbortController();
  const started = Date.now();
  const pending = shieldedRequest('F1', { tunnelSetup: setup, signal: ctl.signal });
  setTimeout(() => ctl.abort(), 30);
  const { entry, data } = await pending;
  const waited = Date.now() - started;
  assert.equal(entry.status, 'cancelled');
  assert.equal(data, null);
  assert.ok(waited < 400, `cancel returned in ${waited}ms, not after setup`);
  assert.equal(mixCalls, 0); // nothing was sent
  // Cancel invalidates the generation: the background setup's
  // late result is discarded, never claims ready (2026-12-19).
  await new Promise((r) => setTimeout(r, 700));
  assert.equal(getTunnelState(), 'failed');
  const next = await shieldedRequest('F1', { tunnelSetup: setup });
  assert.equal(next.entry.status, 'ok');
});

test('recorded hash is canonical-JSON verifiable; verified definition explicit', () => {
  const recomputed = createHash('sha256').update(canonicalRecordedJson()).digest('hex');
  assert.equal(RECORDED_EVIDENCE.contentSha256, recomputed);
  const report = buildReport();
  assert.match(report.verifiedDefinition, /most recent response-validated shielded \(mixnet\) evidence attempt/);
  assert.match(report.verifiedDefinition, /returns the flow to pending/);
  assert.match(report.verifiedDefinition, /does not mean every attempt/);
  assert.match(report.enforcement.leakGuard, /cannot see inside workers/);
  assert.match(report.enforcement.leakGuard, /XHR\/sendBeacon/);
});

test('Leak Guard wraps XHR, sendBeacon, EventSource, Worker (main thread)', () => {
  class FakeXHR { open() {} send() { return 'sent'; } }
  class FakeES { constructor(url) { this.url = url; } }
  class FakeWorker { constructor(url) { this.url = url; } }
  const target = {
    location: { href: 'https://rush69.github.io/shielded-agent-rpc/', origin: 'https://rush69.github.io' },
    fetch: async () => ({ ok: true }),
    XMLHttpRequest: FakeXHR,
    EventSource: FakeES,
    Worker: FakeWorker,
    navigator: { sendBeacon: () => true },
  };
  installLeakGuard(target);
  const before = getLog().filter((e) => e.kind === 'bypass-attempt').length;
  const xhr = new target.XMLHttpRequest();
  xhr.open('GET', 'https://example.com/xhr');
  xhr.send();
  target.navigator.sendBeacon('https://example.com/beacon', 'x');
  new target.EventSource('https://example.com/events');
  new target.Worker('https://rush69.github.io/shielded-agent-rpc/assets/mix-runtime.js');
  const details = getLog().filter((e) => e.kind === 'bypass-attempt').slice(before).map((e) => e.detail).join('\n');
  assert.match(details, /Direct XMLHttpRequest outside gateway: https:\/\/example\.com\/xhr/);
  assert.match(details, /Direct sendBeacon outside gateway/);
  assert.match(details, /Direct EventSource outside gateway/);
  assert.match(details, /Worker created outside gateway/);
  assert.match(details, /traffic inside workers is not visible/);
});

import { NETWORKS, getNetwork, setNetwork, extractLlmText } from '../src/flows.js';
import { reliabilityStats, HISTORICAL_RUNS } from '../src/reliability.js';
import { LOCKDOWN_CSP } from '../src/gateway.js';
import { planTask } from '../src/agent.js';

test('mainnet read-only option: endpoints, WBNB, 5-block F5 range', () => {
  assert.equal(NETWORKS.mainnet.chainId, 56);
  assert.equal(NETWORKS.mainnet.logRangeBlocks, 5);
  assert.equal(NETWORKS.mainnet.logContract, '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c');
  const byId = Object.fromEntries(FLOWS.map((f) => [f.id, f]));
  assert.equal(byId.F1.endpointsByNetwork.mainnet[0].host, 'bsc-rpc.publicnode.com');
  assert.equal(byId.F5.endpointsByNetwork.mainnet.length, 4);
  assert.equal(isDeclaredUrl('https://bsc-rpc.publicnode.com'), true);
  assert.equal(isDeclaredUrl('https://bsc-dataseed.bnbchain.org'), true);
  setNetwork('mainnet');
  assert.equal(getNetwork().id, 'mainnet');
  assert.match(buildReport().network, /mainnet.*chain 56/);
  setNetwork('testnet');
  assert.throws(() => setNetwork('nope'), /Unknown network/);
});

test('reliability stats count PARTIAL, state small sample', () => {
  const st = reliabilityStats([]);
  assert.equal(st.totalRuns, HISTORICAL_RUNS.length);
  assert.equal(st.pass, 4);
  assert.equal(st.partial, 1);
  assert.ok(Math.abs(st.passRate - 4 / 5) < 1e-9);
  assert.match(st.note, /Small sample/);
  assert.match(st.note, /not a guarantee/);
  const withDevice = reliabilityStats([{ verdict: 'PASS', passed: 5, total: 5, tunnelSetupMs: 12000 }]);
  assert.equal(withDevice.totalRuns, 6);
  assert.equal(withDevice.medianTunnelSetupMs, 12000);
  assert.equal(buildReport().reliability.totalRuns >= 3, true);
});

test('lockdown CSP removes declared providers, keeps Nym, no wss scheme', () => {
  for (const host of ['publicnode', 'coingecko', 'pollinations', 'icanhazip', 'bnbchain.org']) {
    assert.ok(!LOCKDOWN_CSP.includes(host), host);
  }
  assert.match(LOCKDOWN_CSP, /validator\.nymtech\.net/);
  assert.ok(!/(^|\s)wss:(\s|;|$)/.test(LOCKDOWN_CSP));
});

test('planner is explicit; LLM text extraction strict', () => {
  const plan = planTask('wallet-summary');
  assert.equal(plan.length, 4);
  assert.match(plan[3], /F3.*shielded-only/);
  assert.equal(extractLlmText({ choices: [{ message: { content: ' hi ' } }] }), 'hi');
  assert.equal(extractLlmText({ choices: [{ message: { content: '' } }] }), null);
  assert.equal(extractLlmText(null), null);
});

import { readFileSync } from 'node:fs';
test('v0.4.7 presentation: scope separation, collapsible cards/threat', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  assert.match(html, /Live session/);
  assert.match(html, /Recorded evidence[\s\S]*BSC testnet \(97\) phone captures only — not live, not mainnet/);
  assert.match(html, /<summary>Protected<\/summary>/);
  assert.match(html, /<summary>Not protected<\/summary>/);
  assert.match(html, /<summary>Enforcement limits<\/summary>/);
  assert.doesNotMatch(html, /Dilindungi|Tidak dilindungi|Batas penegakan/);
  assert.match(html, /Source IP hidden from the destination via the tested Nym route/);
  assert.doesNotMatch(html, /Protected from destinations/);
  assert.match(main, /flow-details/);
  assert.match(main, /recorded testnet evidence is separate/);
  assert.equal(buildReport().version, '0.4.22');
});

test('shared count: badge proof and Report coverage agree on same log', () => {
  // Regression (phone): badge 1/5 flows, Report 0/5 — Report headline
  // was only refreshed on tab switch while the badge updated per log
  // entry. Both must derive the identical count from the same log,
  // and main.js must push it into the Report headline live.
  const log = [
    { kind: 'flow', flowId: 'F4', route: 'clearnet', status: 'ok', latencyMs: 400, at: '2026-12-17T03:00:00Z' },
    { kind: 'flow', flowId: 'F4', route: 'shielded', status: 'ok', latencyMs: 5200, at: '2026-12-17T03:00:06Z' },
    { kind: 'flow', flowId: 'F1', route: 'shielded', status: 'failed', latencyMs: 24000, at: '2026-12-17T03:00:30Z' },
  ];
  assert.equal(proofFromLog(log).verifiedShieldedFlows, 1);
  assert.equal(buildReport(log).coverage.verifiedFlows, 1);
  assert.equal(buildReport(log).coverage.verifiedFlows, proofFromLog(log).verifiedShieldedFlows);
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(main, /proofFromLog\(getLog\(\)\)/);
  assert.match(main, /\$\('coverage-score'\)/);
  assert.match(main, /\$\('count-verified'\)/);
});

test('v0.4.10 header: static opaque topbar, collapse and scroll listener removed', () => {
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  // No collapse machinery anywhere (phone videos 10:15 + 10:20 ghost).
  assert.doesNotMatch(css, /header-compact/);
  assert.doesNotMatch(main, /header-compact/);
  assert.doesNotMatch(main, /addEventListener\('scroll'/);
  assert.doesNotMatch(main, /window\.scrollY/);
  // Static (not sticky), opaque, full-bleed, no blur.
  assert.doesNotMatch(css, /\.topbar \{[^}]*position: sticky/);
  assert.match(css, /\.topbar \{[\s\S]*?position: static;[\s\S]*?width: 100%; max-width: none;[\s\S]*?background-color: #0B0F14;[\s\S]*?backdrop-filter: none;/);
  assert.match(css, /\.topbar > div \{ max-width: 760px; margin: 0 auto;/);
  assert.doesNotMatch(css, /\.topbar \{[^}]*rgba\(11,15,20/);
  assert.doesNotMatch(css, /\.topbar \{[^}]*backdrop-filter: blur/);
});

test('v0.4.11 report hierarchy: summary first, detail sections collapsed', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  // Summary order in the Report tab: coverage -> pending -> counts ->
  // scope -> actions -> collapsed definition -> flows -> reliability ->
  // recorded. Reliability/recorded no longer expand above the flows.
  const order = ['coverage-score', 'report-pending', 'count-row', 'scope-grid',
    'report-actions', 'report-claim', 'report-body', 'reliability-panel', 'recorded-evidence'];
  const idx = order.map((id) => html.indexOf(id));
  assert.ok(idx.every((v) => v >= 0), JSON.stringify(idx));
  assert.deepEqual([...idx].sort((a, b) => a - b), idx);
  // Detail blocks render as collapsed <details>, summaries carry labels.
  assert.match(main, /<details class="report-section recorded-section" id="recorded-details">/);
  assert.match(main, /Recorded evidence — not live/);
  assert.match(main, /Reliability history <span class="meta" id="reliability-meta">/);
  assert.match(main, /Enforcement checks \+ full JSON/);
  assert.match(main, /Flows — tap one for detail/);
  assert.doesNotMatch(main, /class="recorded-box" id="reliability-panel"/);
  // Claim/definition live in the collapsed limits section, not the summary.
  assert.match(html, /What “verified” means — and its limits/);
  assert.match(main, /\$\('report-claim'\)\.textContent = r\.claim/);
  assert.doesNotMatch(main, /coverage-sub'\)\.textContent = `[^`]*\$\{r\.claim\}/);
  // Wait-state "view recorded proof" opens the collapsed section.
  assert.match(main, /\$\('recorded-details'\)/);
  assert.match(main, /rec\.open = true/);
  assert.match(css, /\.report-section > summary/);
  assert.equal(buildReport().version, '0.4.22');
});

test('v0.4.12 report counts+pending derive from same proof, live on log', () => {
  // Regression (phone 10:33 mainnet, mid-run Report): badge/headline
  // 2/5, Verified(session) 3, pending still listing verified flows.
  // Headline, counts, pending and flow flags must all come from the
  // one proofFromLog result, re-applied on every log entry.
  const log = [
    { kind: 'flow', flowId: 'F1', route: 'shielded', status: 'ok', latencyMs: 800, at: '2026-12-17T03:33:22Z' },
    { kind: 'flow', flowId: 'F2', route: 'clearnet', status: 'ok', latencyMs: 500, at: '2026-12-17T03:31:53Z' },
    { kind: 'flow', flowId: 'F2', route: 'shielded', status: 'ok', latencyMs: 8400, at: '2026-12-17T03:33:31Z' },
    { kind: 'flow', flowId: 'F4', route: 'clearnet', status: 'ok', latencyMs: 100, at: '2026-12-17T03:31:50Z' },
    { kind: 'flow', flowId: 'F5', route: 'shielded', status: 'ok', latencyMs: 900, at: '2026-12-17T03:33:40Z', evidence: 'anchor' },
    { kind: 'bypass-test', flowId: null, route: 'clearnet', status: 'blocked', latencyMs: 10, at: '2026-12-17T03:33:41Z', detail: 'CSP' },
  ];
  const proof = proofFromLog(log);
  const r = buildReport(log);
  assert.deepEqual(proof.verifiedFlowIds, ['F1', 'F2']);
  assert.equal(r.coverage.verifiedFlows, proof.verifiedShieldedFlows);
  assert.equal(r.coverage.verifiedFlows, 2);
  // Pending = exactly the unverified configured flows; verified F1/F2
  // and proven bypass never listed.
  assert.deepEqual(r.pending.map((p) => p.id), ['F3', 'F4', 'F5', 'bypass']); // v0.4.20: unapproved-only block is NOT bypass proof without lockdown+declared probe
  // Per-flow flags agree with the same proof.
  for (const f of r.flows) assert.equal(f.verified, proof.verifiedFlowIds.includes(f.id), f.id);
  // Undeclared flowIds never inflate the badge past Report coverage.
  const stray = [...log, { kind: 'flow', flowId: 'X9', route: 'shielded', status: 'ok', latencyMs: 1, at: '2026-12-17T03:33:42Z' }];
  assert.equal(proofFromLog(stray).verifiedShieldedFlows, 2);
  assert.equal(buildReport(stray).coverage.verifiedFlows, 2);
  // main.js: summary re-applied live on every log entry, all Report
  // numbers written inside applyReportSummary from the one report.
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(main, /renderProof\(\);\n  renderReportSummary\(\);\n\}\);/);
  assert.match(main, /function applyReportSummary\(r\) \{[\s\S]*?coverage-score[\s\S]*?count-verified[\s\S]*?report-pending[\s\S]*?data-flow-status/);
  assert.match(main, /function renderReport\(\) \{\n  const r = buildReport\(\);\n  applyReportSummary\(r\);/);
  assert.equal(buildReport().version, '0.4.22');
});

test('audit 2026-12-17: F4 garbage never ok, v6 strict, overhead sign, network-scoped F1/F5', () => {
  const f4 = FLOWS.find((f) => f.id === 'F4');
  assert.equal(f4.validate('<html>challenge</html>'), false);
  assert.equal(f4.validate('85.17.180.103\n'), true);
  assert.equal(extractIp('::::'), null);
  assert.equal(extractIp('1:2:3'), null);
  assert.equal(extractIp('2001:db8::1'), '2001:db8::1');
  const check = judgeChecklist({
    source: 'live', ip: {},
    flows: [{ id: 'F1', attempted: true, shieldedOk: true, clearnetMs: 9000, shieldedMs: 1000 }],
    bypass: {},
  });
  assert.equal(check.latencyRows[0].overhead, '-8.0s');
  // Testnet F1/F5 success does not verify a mainnet-scoped report;
  // network-independent F2 still counts.
  const log = [
    { kind: 'flow', flowId: 'F1', route: 'shielded', status: 'ok', network: 'testnet', latencyMs: 1, at: '2026-12-17T03:00:00Z' },
    { kind: 'flow', flowId: 'F5', route: 'shielded', status: 'ok', network: 'testnet', evidence: 'log-query', latencyMs: 1, at: '2026-12-17T03:00:01Z' },
    { kind: 'flow', flowId: 'F2', route: 'shielded', status: 'ok', network: 'testnet', latencyMs: 1, at: '2026-12-17T03:00:02Z' },
  ];
  assert.deepEqual(proofFromLog(log, 'mainnet').verifiedFlowIds, ['F2']);
  assert.deepEqual(proofFromLog(log, 'testnet').verifiedFlowIds, ['F1', 'F2', 'F5']);
  // Malformed log objects never verify F5 or produce NaN evidence.
  const f5 = FLOWS.find((f) => f.id === 'F5');
  assert.equal(f5.validate({ result: [{ blockNumber: 'latest', address: 'WBNB' }] }), false);
  assert.equal(buildReport().version, '0.4.22');
});

test('v0.4.14 small audit fixes: leak cancel, banner statuses, live detail, latency definition', async () => {
  // Banner/proof failure statuses: http-*/invalid-response count,
  // cancelled/not-configured do not.
  for (const st of ['failed', 'http-500', 'http-404', 'invalid-response']) {
    assert.equal(isFailureStatus(st), true, st);
  }
  for (const st of ['ok', 'cancelled', 'not-configured', 'not-blocked', 'ready', undefined]) {
    assert.equal(isFailureStatus(st), false, String(st));
  }
  const httpFail = proofFromLog([
    { kind: 'flow', flowId: 'F2', route: 'shielded', status: 'http-500', latencyMs: 900, at: '2026-12-17T03:00:00Z' },
  ]);
  assert.equal(httpFail.latestFailed, true);
  const invalid = proofFromLog([
    { kind: 'flow', flowId: 'F4', route: 'shielded', status: 'invalid-response', latencyMs: 900, at: '2026-12-17T03:00:00Z' },
  ]);
  assert.equal(invalid.latestFailed, true);
  const cancelled = proofFromLog([
    { kind: 'flow', flowId: 'F4', route: 'shielded', status: 'cancelled', latencyMs: 900, at: '2026-12-17T03:00:00Z' },
  ]);
  assert.equal(cancelled.latestFailed, false);

  // Judge latency: routingMs (setup excluded) on success AND
  // failure; setup-only failure has no routing latency to claim.
  assert.equal(entriesLatencyMs([
    { latencyMs: 18000, setupMs: 17000, routingMs: 1000 },
    { latencyMs: 500, setupMs: 0, routingMs: 500 },
  ]), 1500);
  assert.equal(entriesLatencyMs([{ latencyMs: 60000, setupMs: 60000, routingMs: 0 }]), null);
  assert.equal(entriesLatencyMs([{ latencyMs: 0, setupMs: 0, routingMs: 0 }]), null);

  // Gateway entries carry the components: slow successful setup is
  // setupMs, request time is routingMs, latencyMs is the total.
  armFreshGateway();
  const slowSetup = async () => {
    await new Promise((r) => setTimeout(r, 120));
    return {
      mixFetch: async () => {
        await new Promise((r) => setTimeout(r, 30));
        return { ok: true, status: 200, text: async () => JSON.stringify({ result: '0x1' }) };
      },
      disconnectMixTunnel: async () => {},
    };
  };
  const okRun = await shieldedRequest('F1', { tunnelSetup: slowSetup });
  assert.equal(okRun.entry.status, 'ok');
  assert.ok(okRun.entry.setupMs >= 100, `setupMs ${okRun.entry.setupMs}`);
  assert.ok(okRun.entry.routingMs >= 20, `routingMs ${okRun.entry.routingMs}`);
  assert.ok(okRun.entry.latencyMs >= okRun.entry.setupMs + 20);
  assert.equal(entriesLatencyMs([okRun.entry]), okRun.entry.routingMs);

  // Failed setup: duration lands in setupMs, not routing latency.
  armFreshGateway();
  const failingSetup = async () => { throw new Error('topology unavailable'); };
  const failRun = await shieldedRequest('F1', { tunnelSetup: failingSetup });
  assert.equal(failRun.entry.status, 'tunnel-unavailable');
  assert.ok(failRun.entry.setupMs >= 400, `setupMs ${failRun.entry.setupMs} (two bounded attempts)`);
  // Chain stops at tunnel failure (no endpoint walk): routing wait
  // is ~0 because nothing was sent. Components sum to the total.
  assert.ok(failRun.entry.routingMs < 500, `routingMs ${failRun.entry.routingMs}`);
  assert.ok(Math.abs(failRun.entry.setupMs + failRun.entry.routingMs - failRun.entry.latencyMs) <= 2);

  // Leak Audit wait/cancel + live Report detail wiring (DOM code,
  // asserted as shipped strings like the other UI regressions).
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  for (const id of ['leak-wait', 'leak-wait-elapsed', 'leak-wait-stage',
    'leak-wait-reassure', 'leak-wait-decision', 'leak-wait-keep',
    'leak-wait-recorded', 'leak-wait-cancel', 'leak-wait-cancel-note']) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
  assert.match(main, /function startLeakWait\(\)/);
  assert.match(main, /runFlow\('F4', \{ mode: 'clearnet', signal, onStage: leakStage \}\)/);
  assert.match(main, /runFlow\('F4', \{ mode: 'shielded', signal, onStage: leakStage \}\)/);
  assert.match(main, /leak-wait-cancel'\)\.addEventListener\('click', \(\) => requestCancel/);
  assert.match(main, /Leak Audit cancelled — no source-IP proof claimed/);
  assert.match(css, /#leak-wait-cancel \{/);
  // Banner covers every failure status, titled with the status.
  assert.match(main, /if \(isFailureStatus\(entry\.status\)\) \{/);
  // Report detail updates in place on every log entry.
  assert.match(main, /data-flow-detail-trace=/);
  assert.match(main, /data-flow-detail-json=/);
  assert.match(main, /id="enforcement-json"/);
  assert.match(main, /id="reliability-detail"/);
  assert.match(main, /id="recorded-live-state"/);
  assert.match(main, /function applyReportSummary\(r\) \{[\s\S]*?data-flow-detail-\$\{key\}[\s\S]*?enforcement-json[\s\S]*?reliability-detail[\s\S]*?recorded-live-state/);
  // Judge caption states the routing-latency definition.
  assert.match(main, /routing attempt time; one-time tunnel setup excluded/);
  assert.equal(buildReport().version, '0.4.22');
});


test('v0.4.15 Today phone polish: version pill, green only on success, micro-text', async () => {
  const { readFile } = await import('node:fs/promises');
  const html = await readFile(new URL('../index.html', import.meta.url), 'utf8');
  const css = await readFile(new URL('../src/style.css', import.meta.url), 'utf8');
  const main = await readFile(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(html, /pill-version[^>]*>v0.4.22</);
  assert.match(css, /\.coverage span \{[^}]*color: var\(--muted\)/);
  assert.match(css, /\.coverage span\.ok \{ color: var\(--shield\); \}/);
  assert.match(main, /coverage-score'\)\.classList\.toggle\('ok', n > 0\)/);
  assert.match(css, /\.meta \{[^}]*font-size: 13px/);
  assert.match(css, /padding-bottom: calc\(84px \+ env\(safe-area-inset-bottom\)\)/);
});

test('F1 contradiction (Today 2026-12-17): header, Report pending and Judge share latest-attempt status', () => {
  // Exact screenshot scenario: F1/F2/F4/F5 shielded ok earlier this
  // session, then a Judge run where F1 clearnet ok but shielded
  // invalid-response. Previously header/Report said 4/5 incl. F1
  // (any-entry proof) while Judge had F1 pending (this-run result).
  const at = (s) => `2026-12-17T07:00:${String(s).padStart(2, '0')}Z`;
  const e = (flowId, route, status, s, extra = {}) => ({
    kind: 'flow', flowId, route, status, network: 'testnet', latencyMs: 1000, at: at(s), ...extra,
  });
  const log = [
    e('F1', 'shielded', 'ok', 1, { evidence: 'block-number' }),
    e('F2', 'shielded', 'ok', 2),
    e('F4', 'shielded', 'ok', 3),
    e('F5', 'shielded', 'ok', 4, { evidence: 'log-query' }),
    // Judge run: clearnet baseline ok never verifies; shielded F1 invalid.
    e('F1', 'clearnet', 'ok', 5, { evidence: 'block-number' }),
    e('F1', 'shielded', 'invalid-response', 6, { evidence: 'block-number' }),
    e('F1', 'shielded', 'ok', 7, { evidence: 'balance' }),
    e('F2', 'shielded', 'ok', 8),
    e('F5', 'shielded', 'ok', 9, { evidence: 'log-query' }),
  ];
  // One shared definition: F1 failed, the rest verified.
  assert.equal(flowStatusFromLog(log, 'F1', 'testnet'), 'failed');
  assert.equal(flowStatusFromLog(log, 'F2', 'testnet'), 'verified');
  const proof = proofFromLog(log, 'testnet');
  assert.deepEqual(proof.verifiedFlowIds, ['F2', 'F4', 'F5']);
  assert.equal(proof.verifiedShieldedFlows, 3);
  // Report coverage = header count; pending = exact complement.
  const r = buildReport(log);
  assert.equal(r.coverage.verifiedFlows, proof.verifiedShieldedFlows);
  assert.deepEqual(r.pending.map((p) => p.id), ['F1', 'F3', 'bypass']);
  assert.equal(r.pending[0].status, 'last shielded run: invalid-response');
  for (const f of r.flows) assert.equal(f.verified, proof.verifiedFlowIds.includes(f.id), f.id);
  // Judge item derived the same way main.js derives it agrees: pending.
  const check = judgeChecklist({
    source: 'live', ip: { changed: true },
    flows: ['F1', 'F2', 'F5'].map((id) => ({
      id, attempted: true,
      shieldedOk: flowStatusFromLog(log, id, 'testnet') === 'verified',
    })),
    bypass: { status: 'blocked' },
  });
  assert.equal(check.verdict, 'PARTIAL');
  assert.equal(check.items.find((i) => i.id === 'flow-F1').status, 'fail');
  assert.match(check.headline, /passed in this run/);
  // Intra-run sub-requests: balance/supply never verify or un-verify F1.
  const blockOkBalanceBad = [
    e('F1', 'shielded', 'ok', 1, { evidence: 'block-number' }),
    e('F1', 'shielded', 'invalid-response', 2, { evidence: 'balance' }),
    e('F1', 'shielded', 'failed', 3, { evidence: 'supply' }),
  ];
  assert.equal(flowStatusFromLog(blockOkBalanceBad, 'F1', 'testnet'), 'verified');
  // Cancelled attempt is not decisive either way.
  const cancelledAfterOk = [
    e('F2', 'shielded', 'ok', 1),
    e('F2', 'shielded', 'cancelled', 2),
  ];
  assert.equal(flowStatusFromLog(cancelledAfterOk, 'F2', 'testnet'), 'verified');
  // Recovery: a later shielded success re-verifies (flaky exit).
  const recovered = [...log, e('F1', 'shielded', 'ok', 10, { evidence: 'block-number' })];
  assert.equal(flowStatusFromLog(recovered, 'F1', 'testnet'), 'verified');
  assert.deepEqual(proofFromLog(recovered, 'testnet').verifiedFlowIds, ['F1', 'F2', 'F4', 'F5']);
  // main.js Judge handler must use the shared status, agent.js tags F1 evidence.
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(main, /flowStatusFromLog\(getLog\(\), flowId, runNetwork\.id\) === 'verified'/);
  const agent = readFileSync(new URL('../src/agent.js', import.meta.url), 'utf8');
  assert.match(agent, /evidence: 'block-number'/);
  assert.match(agent, /evidence: 'balance'/);
  assert.match(agent, /evidence: 'supply'/);
  assert.equal(buildReport().version, '0.4.22');
});


import { rpcErrorDetail } from '../src/gateway.js';

test('F1 tunnel-unavailable is not invalid; RPC error logged; invalid chain retries fresh tunnel', async () => {
  // Screenshot 2026-12-17 17:15: F1 died Step 2/3 connecting,
  // request never sent, yet fallback chain kept walking endpoints.
  assert.equal(isFailureStatus('tunnel-unavailable'), true);
  assert.deepEqual(
    rpcErrorDetail({ error: { code: -32005, message: 'limit exceeded for 203.0.113.9' } }),
    { code: -32005, message: 'limit exceeded for [ip]' },
  );
  armFreshGateway();
  let setupCalls = 0;
  const deadSetup = async () => { setupCalls += 1; throw new Error('insufficient valid nodes'); };
  const beforeDead = getLog().length;
  const dead = await shieldedRequest('F1', { tunnelSetup: deadSetup, evidence: 'block-number' });
  assert.equal(dead.entry.status, 'tunnel-unavailable');
  assert.match(dead.entry.detail, /attempt 1\/4.*tunnel unavailable.*not sent/);
  assert.equal(getLog().slice(beforeDead).filter((e) => e.kind === 'flow').length, 1);
  assert.ok(setupCalls >= 1);

  // All 4 endpoints answer JSON-RPC -32005 (shared-exit rate
  // limit): every invalid detail carries the RPC error, then ONE
  // fresh-tunnel retry of endpoint 1 succeeds and verifies.
  let calls = 0;
  let setups = 0;
  const setup = async () => {
    setups += 1;
    return {
      mixFetch: async () => {
        calls += 1;
        const body = calls <= 4
          ? { jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'limit exceeded' } }
          : { jsonrpc: '2.0', id: 1, result: '0x123' };
        return { ok: true, status: 200, text: async () => JSON.stringify(body) };
      },
      disconnectMixTunnel: async () => {},
    };
  };
  const before = getLog().length;
  const r = await shieldedRequest('F1', { tunnelSetup: setup, evidence: 'block-number' });
  assert.equal(r.entry.status, 'ok');
  assert.match(r.entry.detail, /retry after invalid-response, fresh tunnel/);
  assert.equal(calls, 5);
  assert.ok(setups >= 2, 'retry rebuilt the tunnel');
  const added = getLog().slice(before).filter((e) => e.kind === 'flow');
  assert.equal(added.filter((e) => e.status === 'invalid-response').length, 4);
  assert.ok(added.slice(0, 4).every((e) => e.rpcError?.code === -32005
    && /RPC error -32005: limit exceeded/.test(e.detail)));
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(main, /not verified — Nym tunnel unavailable/);
  assert.equal(buildReport().version, '0.4.22');
});

test('v0.4.20 lockdown mandatory bypass + F3 neutral wording + recorded v0.4.19', () => {
  const log = [
    { kind: 'enforcement', flowId: null, route: 'clearnet', status: 'lockdown-applied', latencyMs: 0, at: '2026-12-18T10:30:00Z', detail: 'lockdown' },
    { kind: 'declared-host-probe', flowId: null, route: 'clearnet', status: 'blocked', latencyMs: 10, at: '2026-12-18T10:30:01Z', detail: 'CSP' },
    { kind: 'bypass-test', flowId: null, route: 'clearnet', status: 'blocked', latencyMs: 10, at: '2026-12-18T10:30:02Z', detail: 'CSP' },
  ];
  assert.equal(buildReport(log).bypassCheck.status, 'blocked');
  assert.equal(buildReport(log.slice(1)).bypassCheck.status, 'failed-unproven');
  const main = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
  assert.match(main, /lockdownBypassProof\(signal\)/);
  const agent = readFileSync(new URL('../src/agent.js', import.meta.url), 'utf8');
  assert.match(agent, /Summarize the given public data in two short sentences/);
  // old prompt-filter-trigger wording removed from payload
  assert.ok(RECORDED_EVIDENCE.runs.some((r) => /v0.4.19/.test(r.build) && /149,141,328/.test(r.result)));
  assert.ok(RECORDED_EVIDENCE.runs.some((r) => /F3 FAILED/.test(r.result)));
});

test('v0.4.22 hard setup timeout: hanging module load fails closed, stale result discarded, retry fresh generation', async () => {
  // Phone 2026-12-19: retry stuck 862.3s, fresh session setup
  // 484.4s. Module load was uncapped. setupTimeoutMs=300 here.
  let resolveLoad;
  const hangingLoad = () => new Promise((r) => { resolveLoad = r; });
  const genBefore = getTunnelGeneration();
  const started = Date.now();
  const ok = await ensureTunnel(null, { rebuild: true, loadModule: hangingLoad, setupTimeoutMs: 300, disconnectTimeoutMs: 10 });
  assert.equal(ok, false);
  assert.ok(Date.now() - started < 2000, 'setup bounded by hard cap, not 500s');
  assert.equal(getTunnelState(), 'failed');
  assert.ok(getTunnelGeneration() > genBefore, 'generation invalidated on timeout');
  // Zombie module load finally resolves: must not claim ready.
  resolveLoad({
    setupMixTunnel: async () => {},
    mixFetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ result: '0x1' }) }),
    disconnectMixTunnel: async () => {},
  });
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(getTunnelState(), 'failed');
  // Retry is a genuinely fresh generation and can succeed.
  const genRetry = getTunnelGeneration();
  const setup = async () => ({
    mixFetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ result: '0x2' }) }),
    disconnectMixTunnel: async () => {},
  });
  assert.equal(await ensureTunnel(null, { rebuild: true, setup, setupTimeoutMs: 2000 }), true);
  assert.ok(getTunnelGeneration() > genRetry);
  assert.equal(getTunnelState(), 'ready');
});

test('v0.4.22 cancel during setup discards stale generation; next run fresh', async () => {
  let setups = 0;
  const setup = async () => {
    setups += 1;
    if (setups === 1) await new Promise((r) => setTimeout(r, 500));
    return {
      mixFetch: async () => ({ ok: true, status: 200, text: async () => JSON.stringify({ result: '0x3' }) }),
      disconnectMixTunnel: async () => {},
    };
  };
  armFreshGateway();
  const ctl = new AbortController();
  const pending = shieldedRequest('F1', { tunnelSetup: setup, signal: ctl.signal });
  setTimeout(() => ctl.abort(), 30);
  const { entry } = await pending;
  assert.equal(entry.status, 'cancelled');
  await new Promise((r) => setTimeout(r, 600)); // zombie setup settles
  assert.equal(getTunnelState(), 'failed'); // discarded, not ready
  const next = await shieldedRequest('F1', { tunnelSetup: setup });
  assert.equal(next.entry.status, 'ok');
  assert.equal(setups, 2);
});

test('v0.4.22 F3 Kilo primary + Pollinations fallback, per-endpoint model, CSP host', async () => {
  const f3 = FLOWS.find((f) => f.id === 'F3');
  assert.equal(f3.endpoints[0].host, 'ai-gateway.kilo.ai');
  assert.equal(f3.endpoints[0].model, 'liquid/lfm-3-1.7b:free');
  assert.equal(f3.endpoints[1].host, 'text.pollinations.ai');
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.match(html, /https:\/\/ai-gateway\.kilo\.ai/);
  // Gateway rewrites model/max_tokens per endpoint, prompt intact.
  const bodies = [];
  const setup = async () => ({
    mixFetch: async (url, init) => {
      bodies.push([url, JSON.parse(init.body)]);
      if (url.includes('kilo')) return { ok: false, status: 429, text: async () => '{"error":"quota"}' };
      return { ok: true, status: 200, text: async () => JSON.stringify({ choices: [{ message: { content: 'Summary.' } }] }) };
    },
    disconnectMixTunnel: async () => {},
  });
  armFreshGateway();
  const { entry, data } = await shieldedRequest('F3', {
    tunnelSetup: setup,
    init: { headers: { 'content-type': 'application/json' }, body: JSON.stringify({ model: 'x', messages: [{ role: 'user', content: 'Data: block=1' }] }) },
  });
  assert.equal(entry.status, 'ok');
  assert.equal(bodies[0][1].model, 'liquid/lfm-3-1.7b:free');
  assert.equal(bodies[0][1].max_tokens, 1500);
  assert.equal(bodies[1][1].model, 'openai');
  assert.equal(bodies[1][1].messages[0].content, 'Data: block=1');
  assert.ok(data.choices[0].message.content);
});

import { selectGatewayCandidates, gatewayPinningCsp, buildLockdownCsp } from '../src/gateway.js';
test('gateway pinning: exact origins only, no wss scheme', () => {
  const node = (id, host, entry = true, port = 9001) => ({ node_id: id, description: {
    declared_role: { entry, mixnode: !entry },
    host_information: { hostname: host, keys: { ed25519: 'EeAkR9FMPaASYE4eAUJaRzD3bLuhUA87bQFbQN5izeg2' } },
    mixnet_websockets: { ws_port: 9000, wss_port: port },
  } });
  const data = { data: [node(1, 'gw1.example.net'), node(2, 'gw2.example.net'), node(3, 'mix.example.net', false), node(4, null), node(5, 'gw1.example.net'), node(6, 'bad host!'), node(7, 'gw3.example.net', true, null)] };
  const cands = selectGatewayCandidates(data, () => 0, 5, null);
  assert.deepEqual(cands.map((c) => c.host).sort(), ['gw1.example.net', 'gw2.example.net']);
  assert.equal(cands[0].wssOrigin.startsWith('wss://'), true);
  const pinCsp = gatewayPinningCsp(cands);
  assert.match(pinCsp, /wss:\/\/gw1\.example\.net:9001/);
  assert.ok(!/(^|\s)wss:(\s|;|$)/.test(pinCsp), 'no bare wss: scheme');
  const lock = buildLockdownCsp(cands);
  assert.match(lock, /wss:\/\/gw2\.example\.net:9001/);
  assert.ok(!/(^|\s)wss:(\s|;|$)/.test(lock), 'lockdown no bare wss: scheme');
  assert.ok(!lock.includes('publicnode'));
});
