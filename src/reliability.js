// Reliability stats (Cemong road-to-100 #1): multi-run Judge demo
// history, not one cherry-picked PASS. Historical phone runs are
// labelled recorded; this device's runs persist in localStorage
// (counts + verdicts only — no IPs, no personal data) and are
// labelled this-device. Pass-rate is shown with its denominator;
// small samples are stated, never dressed up as a guarantee.

export const HISTORICAL_RUNS = [
  { at: '2026-12-16 22:41 WIB', build: 'v0.3.3', network: 'testnet', verdict: 'PASS', passed: 5, total: 5, source: 'recorded phone run' },
  { at: '2026-12-16 23:00 WIB', build: 'v0.3.4', network: 'testnet', verdict: 'PASS', passed: 5, total: 5, source: 'recorded phone run' },
  { at: '2026-12-17 18:06 WIB', build: 'v0.4.19', network: 'testnet', verdict: 'PASS', passed: 5, total: 5, source: 'recorded phone run' },
  { at: '2026-12-17 19:58 WIB', build: 'v0.4.19', network: 'mainnet', verdict: 'PASS', passed: 5, total: 5, source: 'recorded phone video run (numbers not transcribed)' },
  { at: '2026-12-16 23:26 WIB', build: 'v0.3.5', network: 'testnet', verdict: 'PARTIAL', passed: 2, total: 5, source: 'recorded phone run (Nym topology thin; IP + bypass passed, RPC flows failed)' },
];

const KEY = 'shielded-judge-runs-v1';

export function loadDeviceRuns(storage = globalThis.localStorage) {
  try {
    const raw = storage?.getItem(KEY);
    const runs = raw ? JSON.parse(raw) : [];
    return Array.isArray(runs) ? runs.filter((r) => r && r.verdict && r.total) : [];
  } catch { return []; }
}

export function recordDeviceRun(run, storage = globalThis.localStorage) {
  const runs = [...loadDeviceRuns(storage), { ...run, source: 'this device' }].slice(-50);
  try { storage?.setItem(KEY, JSON.stringify(runs)); } catch { /* private mode: stats stay historical */ }
  return runs;
}

function median(nums) {
  if (!nums.length) return null;
  const s = [...nums].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

export function reliabilityStats(deviceRuns = loadDeviceRuns()) {
  const runs = [...HISTORICAL_RUNS, ...deviceRuns];
  const pass = runs.filter((r) => r.verdict === 'PASS').length;
  const partial = runs.filter((r) => r.verdict === 'PARTIAL').length;
  const failed = runs.filter((r) => r.verdict === 'FAILED').length;
  const setups = runs.map((r) => r.tunnelSetupMs).filter((n) => Number.isFinite(n));
  return {
    runs,
    totalRuns: runs.length,
    pass, partial, failed,
    passRate: runs.length ? pass / runs.length : null,
    medianTunnelSetupMs: median(setups),
    note: `Small sample (${runs.length} Judge demo runs: ${HISTORICAL_RUNS.length} recorded phone runs 2026-12-16/17 + ${deviceRuns.length} on this device). Pass-rate is descriptive, not a guarantee; Nym topology thinness caused the PARTIAL run. Failures are counted, not hidden.`,
  };
}
