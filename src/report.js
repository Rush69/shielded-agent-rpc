// Routing Report: reproducible evidence artifact, mapped to the Nym rubric
// (coverage 30% + routing report 25% + E2E 25% + BNB stack 20%).

import { FLOWS, EXCEPTIONS, getNetwork } from './flows.js';
import { reliabilityStats } from './reliability.js';
import { getLog } from './gateway.js';
import { RECORDED_EVIDENCE } from './recorded.js';

function median(nums) {
  if (!nums.length) return null;
  const s = [...nums].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

// Shared proof state (Today review): Console Proof, Flow log and Routing
// Report all derive from the same gateway log, so they can never
// contradict each other (e.g. "No proof yet" above successful flows
// from a Leak Audit run). Pure function of the log — unit-testable.
// Verified = successful mixnet evidence. F5 is stricter: only the
// eth_getLogs response counts (evidence 'log-query'); its
// eth_blockNumber anchor succeeding alone never verifies F5.
export function isVerifiedEntry(e, networkId = getNetwork().id) {
  if (e.kind !== 'flow' || e.route !== 'shielded' || e.status !== 'ok') return false;
  // F1/F5 evidence is network-specific: a testnet success must not
  // count toward a mainnet-scoped Report headline (and vice versa)
  // after toggling network mid-session (audit 2026-12-17). F2/F3/F4
  // are network-independent. Untagged legacy/test entries count.
  if ((e.flowId === 'F1' || e.flowId === 'F5') && e.network && e.network !== networkId) return false;
  if (e.flowId === 'F5') return e.evidence === 'log-query';
  return true;
}

// Every non-ok terminal flow outcome is a failure for banner/proof
// purposes — not only 'failed'. An http-500 or invalid-response
// attempt previously produced no failure banner and no red proof
// card, so a flow could fail on every endpoint quietly
// (audit 2026-12-17). Cancelled/not-configured are not failures.
export function isFailureStatus(status) {
  return status === 'failed' || status === 'invalid-response'
    || /^http-\d+$/.test(status || '');
}

export function proofFromLog(log, networkId = getNetwork().id) {
  const flowEntries = log.filter((e) => e.kind === 'flow');
  // Only declared flows count: an undeclared flowId in the log must
  // never inflate the badge past the Report's covered-flow count.
  const declared = new Set(FLOWS.map((f) => f.id));
  const verified = new Set(flowEntries.filter((e) => isVerifiedEntry(e, networkId)).map((e) => e.flowId).filter((id) => declared.has(id)));
  const latest = [...flowEntries].reverse().slice(0, 4);
  return {
    hasProof: flowEntries.length > 0,
    verifiedShieldedFlows: verified.size,
    verifiedFlowIds: [...verified].sort(),
    latest,
    latestFailed: isFailureStatus(latest[0]?.status),
    anyOk: flowEntries.some((e) => e.status === 'ok'),
  };
}

export function buildReport(log = getLog()) {
  // One proof object drives every number below: per-flow verified
  // flags, pending list and coverage count all derive from it, so
  // they cannot disagree with each other or with the header badge
  // (phone 10:33: badge/headline 2/5, Verified(session) 3, pending
  // still listing verified flows — three render moments mixed).
  const proof = proofFromLog(log);
  const flowRuns = log.filter((e) => e.kind === 'flow');
  const flows = FLOWS.map((f) => {
    const shielded = flowRuns.filter((e) => e.flowId === f.id && e.route === 'shielded');
    const clearnet = flowRuns.filter((e) => e.flowId === f.id && e.route === 'clearnet');
    const okShielded = shielded.filter(isVerifiedEntry);
    const lastShielded = shielded.at(-1) || null;
    return {
      id: f.id,
      plain: f.plain,
      name: f.name,
      purpose: f.purpose,
      host: f.host,
      declaredRoute: f.route,
      notConfigured: !!f.notConfigured,
      verified: proof.verifiedFlowIds.includes(f.id),
      // Verified on the other network only: pending here, labelled
      // as such instead of a misleading 'last run: ok' failure.
      verifiedOtherNetwork: !proof.verifiedFlowIds.includes(f.id)
        && shielded.some((e) => e.status === 'ok' && e.network && e.network !== getNetwork().id
          && (f.id !== 'F5' || e.evidence === 'log-query')),
      shieldedRuns: shielded.length,
      shieldedOk: okShielded.length,
      clearnetRuns: clearnet.length,
      medianShieldedMs: median(okShielded.map((e) => e.routingMs ?? e.latencyMs)),
      medianClearnetMs: median(clearnet.filter((e) => e.status === 'ok').map((e) => e.latencyMs)),
      lastStatus: lastShielded?.status ?? 'not-run',
      lastShieldedMs: lastShielded?.latencyMs ?? null,
      lastAt: lastShielded?.at ?? null,
      // Observed endpoint/result of the most recent run on either route,
      // so the card shows evidence, not just the declared destination.
      lastObserved: [...shielded, ...clearnet].sort((a, b) => a.at.localeCompare(b.at)).at(-1) ?? null,
      observations: flowRuns.filter((e) => e.flowId === f.id),
    };
  });
  const configured = flows.filter((f) => !f.notConfigured);
  const covered = configured.filter((f) => proof.verifiedFlowIds.includes(f.id));
  const bypass = log.filter((e) => e.kind === 'bypass-test').at(-1) || null;
  const bypassAttempts = log.filter((e) => e.kind === 'bypass-attempt').length;

  // Pending work stays visible (Today review): unverified configured
  // flows (incl. F5), the bypass check until it is proven blocked, and
  // F3 not-configured. Never buried behind a green aggregate.
  const pending = [
    ...configured.filter((f) => !proof.verifiedFlowIds.includes(f.id)).map((f) => ({
      id: f.id, label: `${f.plain} (${f.id})`, status: f.verifiedOtherNetwork
        ? 'verified on other network — pending here'
        : f.lastStatus === 'not-run' ? 'not run yet' : `last shielded run: ${f.lastStatus}`,
    })),
    ...(bypass?.status === 'blocked' ? [] : [{
      id: 'bypass', label: 'Bypass test (CSP block proof)',
      status: bypass ? bypass.status : 'not run yet',
    }]),

  ];

  return {
    report: 'Shielded Agent RPC — Routing Report',
    version: '0.4.14',
    verifiedDefinition: 'Verified = at least one successful, response-validated shielded (mixnet) request for that flow in this session (F5: eth_getLogs response only, never its anchor). It does not mean every attempt succeeded, the route is still healthy, or every possible request is leak-free.',
    claim: 'Narrow claim: the flows marked verified returned successfully through the Nym mixnet in this session, and the Leak Audit IP echo saw a changed source IP when it passed. These checks do not prove every possible request is leak-free.',
    pending,
    generatedAt: new Date().toISOString(),
    network: `${getNetwork().label} (chain ${getNetwork().chainId})`,
    coverage: {
      declaredFlows: FLOWS.length,
      configuredFlows: configured.length,
      verifiedFlows: covered.length,
      shieldedOkFlows: covered.length,
      clearnetApplicationFlows: flowRuns.filter((e) => e.route === 'clearnet').length,
      note: 'A flow counts as covered only after a successful mixnet request with routing evidence. All 5 declared flows are configured in v0.4.0 (F3 LLM via free keyless endpoint, shielded-only, public facts only); unverified flows stay pending above.',
    },
    flows,
    exceptions: EXCEPTIONS,
    bypassCheck: bypass
      ? { status: bypass.status, detail: bypass.detail, at: bypass.at, detectedAttempts: bypassAttempts }
      : { status: 'not-run', detectedAttempts: bypassAttempts },
    enforcement: {
      gateway: 'All application flows go through shieldedRequest() in src/gateway.js; undeclared flows are refused. Tunnel connect/recovery is single-flight with generation IDs: simultaneous failures trigger one rebuild, stale-generation failures cannot degrade a recovered tunnel, a timed-out route is marked degraded and recovers before the next shielded request, retries are bounded with jitter, and a shielded request is never silently sent over clearnet.',
      leakGuard: 'Detection layer (main thread only): direct fetch/XHR/sendBeacon/WebSocket/EventSource/Worker creation outside the gateway is logged as DETECTED (same-origin static/runtime assets are the declared X1 exception). Detection is not prevention. Leak Guard cannot see inside workers, including the SDK worker: a worker opening a wss: connection (allowed scheme for entry gateways) would not be detected by Leak Guard. CSP worker-src limits worker scripts to self/blob; no stronger worker claim is made.',
      csp: 'Prevention layer: CSP connect-src blocks direct https to unapproved destinations. wss: is allowed as a scheme because entry gateways are decentralized community nodes on arbitrary hostnames (forceTls set, plain ws: never used); CSP cannot stop a direct wss connection. Destination-based, not transport-aware.',
      lockdown: 'Optional clearnet lockdown: a second stricter CSP meta removes declared provider hosts from connect-src after the baseline (browser enforces policy intersection; baseline then needs reload). Proof is a declared-host probe securitypolicyviolation, never assumed.',
      limits: 'No protection claimed against arbitrary malicious code, browser extensions, compromised runtimes, or OS-level traffic. The Nym entry gateway sees the connecting IP; destinations see the exit IP and, unless separately encrypted, request content. On-chain activity remains public.',
    },
    reliability: reliabilityStats(),
    recordedEvidence: RECORDED_EVIDENCE,
    observations: log,
  };
}

export function downloadReport() {
  const blob = new Blob([JSON.stringify(buildReport(), null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `routing-report-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}
