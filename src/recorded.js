// Recorded evidence (Today review 2026-12-16): genuine successful
// phone captures from 2026-12-16, shown when the live Nym topology
// is too thin to connect at judging time. These are historical
// observations, NOT live results: they never count toward the
// session's verified-flow coverage, and the current live tunnel
// state / failure is shown separately next to them. IPs redacted.
export const RECORDED_EVIDENCE = {
  // Verifiable: SHA-256 hex of canonicalRecordedJson() below
  // (JSON.stringify of {label,capturedOn,runs,judge} in that key
  // order). Unit test recomputes it with node:crypto and asserts
  // equality — edit any recorded datum and the test goes red
  // until this hash is recomputed the same way.
  contentSha256: '6443968cb1e3cc1801fbb5270b9b449c27cd49f06cd66368278888d781c85777',
  reliability: 'Phone evidence: Judge demo 5/5 PASS 2026-12-16 v0.3.3 and 2026-12-17 v0.4.19 testnet + mainnet (video), Leak PASS both networks v0.4.19; thin-topology failures also recorded same days; not a success-rate statistic.',
  label: 'Recorded, not live',
  capturedOn: '2026-12-16 to 2026-12-18 (WIB), Android phone v0.4.19 runs + labelled Node record runs',
  note: 'Historical captures only. They do not count as verified in this session, and they do not prove the mixnet is reachable right now — use the live retry below for present state.',
  runs: [
    {
      at: '2026-12-17 18:06 WIB', build: 'v0.4.19', flowId: 'F1+F2+F4+F5+BYPASS',
      flow: 'Judge demo full sequence, BSC testnet 97 (phone)', route: 'clearnet baseline vs shielded via Nym mixnet',
      result: 'JUDGE DEMO PASS 5/5 checklist items on the then-current build; F5 eth_getLogs range 148,991,279-148,991,298 via Nym, 2 WBNB logs matched; session 4/5 flows verified (F3 not in Judge checklist, not recorded then); Leak Audit SOURCE IP CHANGED same evening (IPs redacted)',
      latency: 'F5 shielded 20.6s vs clearnet 1.1s (other latencies not transcribed, not invented)',
    },
    {
      at: '2026-12-17 19:58 WIB', build: 'v0.4.19', flowId: 'F1+F2+F4+F5+BYPASS',
      flow: 'Judge demo + Leak Audit, BSC mainnet 56 read-only (phone video)', route: 'clearnet baseline vs shielded via Nym mixnet',
      result: 'JUDGE DEMO PASS 5/5 checklist + Leak SOURCE IP CHANGED on mainnet read-only, captured on phone video; run numbers were not transcribed and are not invented here',
      latency: 'not transcribed',
    },
    {
      at: '2026-12-18 12:54 WIB', build: 'v0.4.19 endpoints (Node VM record, not browser/phone)', flowId: 'F1+F2+F4+F5',
      flow: 'Record run 2, BSC testnet 97, SDK mix-fetch 3.1.2', route: 'shielded via Nym mixnet',
      result: 'F1 block 149,141,328; F2 BNB $432.09; F5 eth_getLogs range 149,141,323-149,141,342, 0 WBNB logs in range; F4 source IP changed (redacted). F3 FAILED: provider prompt filter HTTP 400 on the old wording (diagnosed, wording fixed in v0.4.20, shielded re-proof pending). Bypass CSP cannot be proven in Node.',
      latency: 'tunnel setup 42.8s; F1 shielded 15.9s vs clearnet 1.4s; F2 5.3s vs 2.5s; F5 1.3s; F4 5.2s; F3 failed 22.7s',
    },
    {
      at: '2026-12-16 14:55 WIB', build: 'v0.1.2', flowId: 'F1',
      flow: 'BSC testnet RPC', route: 'shielded via Nym mixnet',
      result: 'BSC testnet block 148,774,487 returned',
      latency: '1.1s (tunnel setup 16.5s)',
    },
    {
      at: '2026-12-16 14:55 WIB', build: 'v0.1.2', flowId: 'F2',
      flow: 'BNB price', route: 'shielded via Nym mixnet',
      result: 'BNB $431.48 returned',
      latency: '5.5s',
    },
    {
      at: '2026-12-16 15:21 WIB', build: 'v0.2.0', flowId: 'F4',
      flow: 'IP echo (Leak Audit)', route: 'clearnet baseline vs shielded via Nym mixnet',
      result: 'SOURCE IP CHANGED — clearnet •••.•••.•••.5 vs shielded exit •••.•••.•••.50 (IPs redacted)',
      latency: 'shielded 19.3s (attempt 1/6, icanhazip.com)',
    },
    {
      at: '2026-12-16 17:05 WIB', build: 'v0.2.2', flowId: 'F1+F2',
      flow: 'BSC testnet RPC + BNB price', route: 'shielded via Nym mixnet',
      result: '2 shielded flows verified in that session',
      latency: 'F1 0.6s / 21.6s, F2 15.2s (api.coingecko.com)',
    },
    {
      at: '2026-12-16 22:41 WIB', build: 'v0.3.3', flowId: 'F1+F2+F4+F5+BYPASS',
      flow: 'Judge demo full sequence', route: 'clearnet baseline vs shielded via Nym mixnet',
      result: 'JUDGE DEMO PASS 5/5 demo checklist items; F5 eth_getLogs shielded ok, direct fetch to unapproved host blocked by CSP, SOURCE IP CHANGED (IPs redacted)',
      latency: 'F1 shielded 7.4s, F2 9.5s, F5 12.7s (clearnet 0.6s/1.2s/0.2s)',
    },
  ],
  // Same verdict template as the live Judge demo (judge.js), fed
  // only with the single 2026-12-16 22:41 WIB v0.3.3 Judge demo
  // run (IP diff + F1/F2/F5 latencies + bypass blocked, IPs
  // redacted) — not mixed with the earlier captures above.
  judge: {
    source: 'recorded',
    ip: { clear: '••• (redacted)', shielded: '••• (redacted, different)', changed: true },
    flows: [
      { id: 'F1', label: 'Chain status check', shieldedOk: true, attempted: true, clearnetMs: 600, shieldedMs: 7400, result: 'Chain status returned via Nym (2026-12-16 22:41 WIB, v0.3.3 Judge demo run).' },
      { id: 'F2', label: 'BNB price', shieldedOk: true, attempted: true, clearnetMs: 1200, shieldedMs: 9500, result: 'BNB price returned via Nym (2026-12-16 22:41 WIB, v0.3.3 Judge demo run).' },
      { id: 'F5', label: 'Event log query', shieldedOk: true, attempted: true, clearnetMs: 200, shieldedMs: 12700, result: 'eth_getLogs returned via Nym (2026-12-16 22:41 WIB, v0.3.3).' },
    ],
    bypass: { status: 'blocked', detail: 'Direct fetch to unapproved host blocked by CSP securitypolicyviolation (2026-12-16 22:41 WIB, v0.3.3).' },
  },
  // Bypass-denied proof is a live check, not a recorded claim: it
  // only passes in a session where the browser fires a CSP
  // securitypolicyviolation for the deliberate direct fetch.
  bypass: {
    status: 'live-check-only',
    detail: 'Run the bypass test in this session: PASS requires a browser securitypolicyviolation event (connect-src) for a deliberate direct fetch to an unapproved destination, detected by Leak Guard and blocked by CSP. A bare fetch failure is reported failed-unproven, never as blocked.',
  },
};

// Canonical form hashed into contentSha256. Key order is part of
// the definition; do not reorder without recomputing the hash.
export function canonicalRecordedJson(evidence = RECORDED_EVIDENCE) {
  return JSON.stringify({
    label: evidence.label,
    capturedOn: evidence.capturedOn,
    runs: evidence.runs,
    judge: evidence.judge,
  });
}
