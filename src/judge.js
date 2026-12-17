// Judge Demo rubric checklist (Gemini highest-impact, 2026-12-16):
// one complete, scannable verdict template used by BOTH the live
// Judge demo and the recorded-evidence panel, so judges compare
// like with like. Pure builder — unit-testable, no DOM, no network.
//
// Rubric items: source-IP diff (F4), three shielded flows with
// clearnet-vs-Nym latency (F1/F2/F5), bypass-denied as the final
// step. Honesty rules: PASS only when every item passes; a failed
// or missing item stays visibly pending (never silently dropped,
// never counted); recorded input can never produce a live claim.

export const JUDGE_FLOW_IDS = ['F1', 'F2', 'F5'];

const fmtMs = (ms) => (ms != null && Number.isFinite(ms) ? `${(ms / 1000).toFixed(1)}s` : '—');

// input: {
//   source: 'live' | 'recorded',
//   ip: { clear, shielded, changed }   // changed explicit for redacted recorded IPs
//   flows: [{ id, label, result, clearnetMs, shieldedMs, shieldedOk, attempted }]
//   bypass: { status, detail }          // 'blocked' is the only pass
// }
export function judgeChecklist(input) {
  const recorded = input.source === 'recorded';
  const items = [];

  const { clear, shielded } = input.ip || {};
  const ipChanged = input.ip?.changed ?? (clear && shielded ? clear !== shielded : null);
  items.push({
    id: 'ip-diff',
    label: 'Source IP diff (F4)',
    status: ipChanged === true ? 'pass' : ipChanged === false ? 'fail' : 'pending',
    detail: ipChanged === true
      ? `Providers saw ${shielded} via Nym, not ${clear}.`
      : ipChanged === false
        ? 'Same IP on both paths — routing evidence failed.'
        : 'Pending — IP comparison did not complete both paths.',
  });

  const latencyRows = JUDGE_FLOW_IDS.map((id) => {
    const f = (input.flows || []).find((x) => x.id === id) || {};
    const ok = f.shieldedOk === true;
    items.push({
      id: `flow-${id}`,
      label: `${f.label || id} (${id}) via Nym`,
      status: ok ? 'pass' : f.attempted ? 'fail' : 'pending',
      detail: ok
        ? (f.result || 'Returned through the mixnet.')
        : f.attempted
          ? 'Pending — shielded run failed this time; failure is in the log, not hidden.'
          : 'Pending — not run yet.',
    });
    return {
      id,
      label: f.label || id,
      clearnet: fmtMs(f.clearnetMs),
      shielded: fmtMs(f.shieldedMs),
      // Privacy cost is only claimed when both sides actually ran.
      // Signed honestly: a retry-slowed clearnet baseline can be
      // slower than Nym; '+-8.0s' is not a number (audit 2026-12-17).
      overhead: f.clearnetMs != null && f.shieldedMs != null
        ? `${f.shieldedMs >= f.clearnetMs ? '+' : ''}${((f.shieldedMs - f.clearnetMs) / 1000).toFixed(1)}s`
        : '—',
    };
  });

  const bypassStatus = input.bypass?.status;
  items.push({
    id: 'bypass',
    label: 'Direct fetch to unapproved host denied (CSP, final step)',
    status: bypassStatus === 'blocked' ? 'pass'
      : bypassStatus === 'not-blocked' ? 'fail' : 'pending',
    detail: bypassStatus === 'blocked'
      ? 'Direct fetch to an unapproved destination was blocked by CSP (securitypolicyviolation), detected by Leak Guard.'
      : bypassStatus === 'not-blocked'
        ? 'Direct fetch succeeded — CSP did not block it in this deployment. Reported honestly.'
        : 'Pending — bypass PASS requires a live CSP securitypolicyviolation event; a bare fetch failure proves nothing.',
  });

  const passed = items.filter((i) => i.status === 'pass').length;
  const verdict = passed === items.length ? 'PASS' : passed > 0 ? 'PARTIAL' : 'FAILED';
  const pendingLabels = items.filter((i) => i.status !== 'pass').map((i) => i.label);
  const prefix = recorded ? 'RECORDED JUDGE CHECKLIST (not live)' : 'JUDGE DEMO';
  // Checklist count != flow count: these 5 items are IP diff (F4) +
  // F1/F2/F5 + CSP bypass (no F3), while the session badge counts
  // verified flows among F1-F5. Name the set so x/5 vs y/5 never
  // looks contradictory (Today review 2026-12-17).
  const setNote = 'checklist items = IP diff + F1/F2/F5 + CSP bypass, not the F1–F5 flow count';
  // Scope named in every verdict: this checklist is one run's
  // snapshot; the header/Report count is the live session state
  // under the same latest-attempt definition, so at render time a
  // flow pending here is pending there too (Today 2026-12-17).
  const scope = recorded ? 'in the recorded run' : 'in this run';
  const headline = verdict === 'PASS'
    ? `✓ ${prefix} PASS — ${passed}/${items.length} Judge checklist items passed ${scope} (${setNote}).`
    : `${verdict === 'PARTIAL' ? '◐' : '✗'} ${prefix} ${verdict} — ${passed}/${items.length} Judge checklist items passed ${scope} (${setNote}). Pending: ${pendingLabels.join('; ')}. Nothing was sent directly as a fallback.`;

  return { source: recorded ? 'recorded' : 'live', verdict, passed, total: items.length, items, latencyRows, headline };
}

// Routing attempt time for a flow run: all logged attempts
// (failures + retry backoff included), excluding one-time tunnel
// setup/rebuild (entry.setupMs, logged separately as X2) on BOTH
// success and failure. Previously a successful setup was excluded
// from flow latency while a failed setup's whole duration counted,
// so the clearnet-vs-Nym comparison changed definition with the
// outcome (audit 2026-12-17). Legacy entries without routingMs
// fall back to latencyMs. Retry backoff between attempts counts
// as routing wait; a run with zero routing time (cancelled before
// sending) has no routing latency to claim — null renders as
// '—', never a fake-fast 0.0s.
export function entriesLatencyMs(entries) {
  if (!entries?.length) return null;
  const total = entries.reduce((a, e) => a + (e.routingMs ?? e.latencyMs ?? 0), 0);
  return total > 0 ? total : null;
}
