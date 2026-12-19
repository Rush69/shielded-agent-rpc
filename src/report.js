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

// Shared proof state (Today review): Console Proof, Flow log, Routing
// Report and the Judge Demo per-flow status all derive from the same
// gateway log via flowStatusFromLog(), so they can never contradict
// each other. Pure function of the log — unit-testable.
//
// ONE per-flow status definition (Today 2026-12-17, F1 contradiction:
// header 4/5 incl. F1 while the Judge block had F1 pending): a flow is
// verified only while its LATEST decisive shielded evidence attempt
// succeeded. An earlier success never keeps a flow verified after a
// later failed/invalid shielded attempt, and a clearnet success never
// counts. Evidence attempt = the request that proves the flow: F1
// eth_blockNumber (its balance/supply sub-requests are tagged
// evidence 'balance'/'supply' and never verify or un-verify F1 —
// previously a balance ok counted F1 verified while the Judge item,
// keyed on blockNumber, stayed pending), F5 eth_getLogs (evidence
// 'log-query'; its anchor never counts). Untagged legacy/test F1
// entries count as block evidence. Cancelled/not-configured attempts
// are not decisive: cancelling a run neither verifies nor erases.
export function isEvidenceEntry(e, networkId = getNetwork().id) {
  if (e.kind !== 'flow' || e.route !== 'shielded') return false;
  // F1/F5 evidence is network-specific: a testnet success must not
  // count toward a mainnet-scoped Report headline (and vice versa)
  // after toggling network mid-session (audit 2026-12-17). F2/F3/F4
  // are network-independent. Untagged legacy/test entries count.
  if ((e.flowId === 'F1' || e.flowId === 'F5') && e.network && e.network !== networkId) return false;
  if (e.flowId === 'F5') return e.evidence === 'log-query';
  if (e.flowId === 'F1') return e.evidence == null || e.evidence === 'block-number';
  return true;
}

export function isVerifiedEntry(e, networkId = getNetwork().id) {
  return e.status === 'ok' && isEvidenceEntry(e, networkId);
}

// 'verified' | 'failed' | 'not-run' for one flow, from its latest
// decisive (ok or failure-status) shielded evidence entry.
export function flowStatusFromLog(log, flowId, networkId = getNetwork().id) {
  const decisive = log.filter((e) => e.flowId === flowId
    && isEvidenceEntry(e, networkId)
    && (e.status === 'ok' || isFailureStatus(e.status)));
  const last = decisive.at(-1);
  if (!last) return 'not-run';
  return last.status === 'ok' ? 'verified' : 'failed';
}

// Every non-ok terminal flow outcome is a failure for banner/proof
// purposes — not only 'failed'. An http-500 or invalid-response
// attempt previously produced no failure banner and no red proof
// card, so a flow could fail on every endpoint quietly
// (audit 2026-12-17). Cancelled/not-configured are not failures.
export function isFailureStatus(status) {
  return status === 'failed' || status === 'tunnel-unavailable' || status === 'invalid-response'
    || /^http-\d+$/.test(status || '');
}

export function proofFromLog(log, networkId = getNetwork().id) {
  const flowEntries = log.filter((e) => e.kind === 'flow');
  // Only declared flows count, each by the shared latest-attempt
  // status: an undeclared flowId never inflates the badge, and a
  // flow whose latest shielded evidence attempt failed is pending
  // here exactly as in the Report pending list and Judge checklist.
  const verified = new Set(FLOWS.map((f) => f.id)
    .filter((id) => flowStatusFromLog(log, id, networkId) === 'verified'));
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
    // Last decisive evidence attempt (same entry flowStatusFromLog
    // keys on), so a pending flow's "last shielded run" can never
    // read 'ok' from a balance/supply sub-request or a stale success.
    const lastShielded = shielded.filter((e) => isEvidenceEntry(e)
      && (e.status === 'ok' || isFailureStatus(e.status))).at(-1) || null;
    return {
      id: f.id,
      plain: f.plain,
      name: f.name,
      purpose: f.purpose,
      host: f.host,
      declaredRoute: f.route,
      notConfigured: !!f.notConfigured,
      verified: proof.verifiedFlowIds.includes(f.id),
      // Verified on the other network only (network-scoped F1/F5,
      // no decisive attempt on this network yet, latest decisive
      // attempt there succeeded): pending here, labelled as such
      // instead of a misleading 'last run: ok' failure. A failure
      // on THIS network is reported as that failure, never masked
      // by an other-network success.
      verifiedOtherNetwork: (f.id === 'F1' || f.id === 'F5')
        && flowStatusFromLog(log, f.id) === 'not-run'
        && flowStatusFromLog(log, f.id, getNetwork().id === 'mainnet' ? 'testnet' : 'mainnet') === 'verified',
      shieldedRuns: shielded.length,
      // Run statistic over every shielded entry (incl. F1 balance/
      // supply sub-requests); the median below is evidence-only.
      shieldedOk: shielded.filter((e) => e.status === 'ok').length,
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
  // Bypass PASS requires the mandatory lockdown proof: lockdown
  // applied + declared-host probe blocked + unapproved-host probe
  // blocked (review 2026-12-18). Unapproved-only block (pre-v0.4.20
  // behaviour / legacy log) is reported as not proven.
  const bypassRaw = log.filter((e) => e.kind === 'bypass-test').at(-1) || null;
  const declaredProbe = log.filter((e) => e.kind === 'declared-host-probe').at(-1) || null;
  const lockdownEntry = log.filter((e) => e.kind === 'enforcement' && e.status === 'lockdown-applied').at(-1) || null;
  const bypassProven = lockdownEntry && declaredProbe?.status === 'blocked' && bypassRaw?.status === 'blocked';
  const bypass = bypassRaw ? {
    ...bypassRaw,
    status: bypassProven ? 'blocked' : (bypassRaw.status === 'blocked' ? 'failed-unproven' : bypassRaw.status),
    detail: bypassProven
      ? 'Lockdown applied; declared-host and unapproved-host direct fetches both blocked by CSP (securitypolicyviolation). Arbitrary wss CSP-blocked by gateway pinning; worker traffic invisible to Leak Guard (disclosed).'
      : `${bypassRaw.detail} Mandatory lockdown proof incomplete: lockdown=${lockdownEntry ? 'applied' : 'not applied'}, declared-host probe=${declaredProbe?.status ?? 'not run'}, unapproved-host probe=${bypassRaw.status}.`,
  } : null;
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
    version: '0.4.22',
    verifiedDefinition: 'Verified = the most recent response-validated shielded (mixnet) evidence attempt for that flow in this session succeeded (F1: eth_blockNumber; F5: eth_getLogs response only, never its anchor). A later failed/invalid shielded attempt returns the flow to pending — an earlier success or a clearnet success never keeps it verified, so this count, the pending list and the Judge checklist per-flow status always agree. It does not mean every attempt succeeded, the route is still healthy, or every possible request is leak-free.',
    claim: 'Narrow claim: the flows marked verified most recently returned successfully through the Nym mixnet in this session, and the Leak Audit IP echo saw a changed source IP when it passed. These checks do not prove every possible request is leak-free.',
    pending,
    generatedAt: new Date().toISOString(),
    network: `${getNetwork().label} (chain ${getNetwork().chainId})`,
    coverage: {
      declaredFlows: FLOWS.length,
      configuredFlows: configured.length,
      verifiedFlows: covered.length,
      shieldedOkFlows: covered.length,
      clearnetApplicationFlows: flowRuns.filter((e) => e.route === 'clearnet').length,
      note: 'A flow counts as covered only while its latest shielded evidence attempt succeeded; a later failure returns it to pending above. All 5 declared flows are configured in v0.4.0 (F3 LLM via free keyless endpoint, shielded-only, public facts only).',
    },
    flows,
    exceptions: EXCEPTIONS,
    bypassCheck: bypass
      ? { status: bypass.status, detail: bypass.detail, at: bypass.at, detectedAttempts: bypassAttempts }
      : { status: 'not-run', detectedAttempts: bypassAttempts },
    enforcement: {
      gateway: 'All application flows go through shieldedRequest() in src/gateway.js; undeclared flows are refused. Tunnel connect/recovery is single-flight with generation IDs: simultaneous failures trigger one rebuild, stale-generation failures cannot degrade a recovered tunnel, a timed-out route is marked degraded and recovers before the next shielded request, retries are bounded with jitter, and a shielded request is never silently sent over clearnet.',
      leakGuard: 'Detection layer (main thread only): direct fetch/XHR/sendBeacon/WebSocket/EventSource/Worker creation outside the gateway is logged as DETECTED (same-origin static/runtime assets are the declared X1 exception). Detection is not prevention. Leak Guard cannot see inside workers, including the SDK worker, but CSP restricts worker connections to declared https hosts and pinned exact entry-gateway wss origins; arbitrary wss is blocked. CSP worker-src limits worker scripts to self/blob.',
      csp: 'Prevention layer: CSP connect-src blocks direct https to unapproved destinations. Static CSP allows only 8 exact entry-gateway wss origins (no wss: scheme); gateway pinning at page load fetches Nym topology, narrows to the subset still listed, and passes the chosen identity as preferredGateway (forceTls set, plain ws: never used); arbitrary direct wss is CSP-blocked from page load. A script could still connect to a pinned gateway host itself. Destination-based, not transport-aware.',
      lockdown: 'Mandatory clearnet lockdown before any bypass PASS (v0.4.20): a second stricter CSP meta removes declared provider hosts from connect-src after the baseline (browser enforces policy intersection; baseline then needs reload). Proof is a declared-host probe securitypolicyviolation, never assumed.',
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
