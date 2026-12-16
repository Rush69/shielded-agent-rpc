// Recorded evidence (Today review 2026-12-16): genuine successful
// phone captures from 2026-12-16, shown when the live Nym topology
// is too thin to connect at judging time. These are historical
// observations, NOT live results: they never count toward the
// session's verified-flow coverage, and the current live tunnel
// state / failure is shown separately next to them. IPs redacted.
export const RECORDED_EVIDENCE = {
  label: 'Recorded, not live',
  capturedOn: '2026-12-16 (WIB), Android phone, GitHub Pages build',
  note: 'Historical captures only. They do not count as verified in this session, and they do not prove the mixnet is reachable right now — use the live retry below for present state.',
  runs: [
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
  ],
  // Same verdict template as the live Judge demo (judge.js), fed
  // only with what was actually captured: IP diff + F1/F2 shielded
  // latencies. F5, clearnet latencies and bypass were not captured
  // in these runs, so they stay pending in the recorded checklist
  // too — recorded evidence never upgrades itself.
  judge: {
    source: 'recorded',
    ip: { clear: '•••.5', shielded: '•••.50', changed: true },
    flows: [
      { id: 'F1', label: 'Chain status check', shieldedOk: true, attempted: true, clearnetMs: null, shieldedMs: 1100, result: 'BSC testnet block 148,774,487 returned via Nym (2026-12-16 14:55 WIB, v0.1.2; tunnel setup 16.5s separate).' },
      { id: 'F2', label: 'BNB price', shieldedOk: true, attempted: true, clearnetMs: null, shieldedMs: 5500, result: 'BNB $431.48 returned via Nym (2026-12-16 14:55 WIB, v0.1.2).' },
      { id: 'F5', label: 'Event log query', shieldedOk: false, attempted: false, clearnetMs: null, shieldedMs: null, result: null },
    ],
    bypass: { status: 'live-check-only' },
  },
  // Bypass-denied proof is a live check, not a recorded claim: it
  // only passes in a session where the browser fires a CSP
  // securitypolicyviolation for the deliberate direct fetch.
  bypass: {
    status: 'live-check-only',
    detail: 'Run the bypass test in this session: PASS requires a browser securitypolicyviolation event (connect-src) for a deliberate direct fetch to an unapproved destination, detected by Leak Guard and blocked by CSP. A bare fetch failure is reported failed-unproven, never as blocked.',
  },
};
