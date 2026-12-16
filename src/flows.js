// Flow Registry — single source of truth for every outbound flow.
// A flow not listed here cannot leave the app through shieldedRequest().

export const SAMPLE_WALLET = '0x0000000000000000000000000000000000000000';

export const FLOWS = [
  {
    id: 'F1',
    name: 'BSC testnet RPC',
    purpose: 'Chain state: block number, balance, contract reads (chain 97)',
    host: 'data-seed-prebsc-1-s1.bnbchain.org:8545',
    url: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
    method: 'POST',
    route: 'mixnet',
  },
  {
    id: 'F2',
    name: 'BNB price',
    purpose: 'BNB/USD spot price for agent summaries',
    host: 'api.coingecko.com',
    url: 'https://api.coingecko.com/api/v3/simple/price?ids=binancecoin&vs_currencies=usd',
    method: 'GET',
    route: 'mixnet',
  },
  {
    id: 'F3',
    name: 'Agent LLM call',
    purpose: 'Optional LLM enhancement. Baseline planner runs without it; no key is bundled, so v0 reports this flow honestly as not configured.',
    host: '(not configured)',
    url: null,
    method: 'POST',
    route: 'mixnet',
    notConfigured: true,
  },
  {
    id: 'F4',
    name: 'IP echo',
    // Verified 2026-12-16: echo reliability is exit-dependent. Phone test:
    // icanhazip/checkip/ipify all timed out shielded while F1/F2 shielded
    // worked. Node retest (3 tunnels): sequential app-order requests to
    // all six endpoints below succeeded in ~5-7s each; parallel requests
    // queue inside the SDK and starve later attempts, so attempts stay
    // sequential. Every attempt is logged. All six send CORS headers for
    // the labelled clearnet baseline. Per-attempt cap 26s shielded: the
    // SDK's own operation timeout is ~24s, and one phone attempt hung to
    // the old 45s cap — a tighter cap reaches the fallback sooner.
    purpose: 'Source-IP evidence: what the destination sees (6-endpoint fallback chain: exit-dependent echo reliability, every attempt logged)',
    host: 'icanhazip.com (+ 5 fallbacks)',
    url: 'https://icanhazip.com/',
    endpoints: [
      { host: 'icanhazip.com', url: 'https://icanhazip.com/' },
      { host: 'checkip.amazonaws.com', url: 'https://checkip.amazonaws.com/' },
      { host: 'api.ipify.org', url: 'https://api.ipify.org?format=json' },
      { host: 'httpbin.org', url: 'https://httpbin.org/ip' },
      { host: 'jsonip.com', url: 'https://jsonip.com/' },
      { host: 'www.cloudflare.com', url: 'https://www.cloudflare.com/cdn-cgi/trace' },
    ],
    attemptTimeoutMs: { shielded: 26000, clearnet: 8000 },
    method: 'GET',
    route: 'mixnet',
  },
  {
    id: 'F5',
    name: 'Explorer lookup',
    purpose: 'BscScan testnet API: recent transactions for the sample wallet',
    host: 'api-testnet.bscscan.com',
    url: `https://api-testnet.bscscan.com/api?module=account&action=txlist&address=${SAMPLE_WALLET}&page=1&offset=5&sort=desc`,
    method: 'GET',
    route: 'mixnet',
  },
];

export const EXCEPTIONS = [
  {
    id: 'X1',
    name: 'Static assets',
    purpose: 'This page itself, served by the hosting provider',
    route: 'clearnet',
    reason: 'Declared exception. No application data flows here.',
  },
  {
    id: 'X2',
    name: 'Nym tunnel bootstrap',
    purpose: 'Topology discovery + gateway connection for the mixnet tunnel',
    route: 'infrastructure',
    reason: 'Declared exception. The entry gateway sees the connecting IP; application destinations do not.',
  },
];

export function flowById(id) {
  return FLOWS.find((f) => f.id === id) || null;
}

export function isDeclaredUrl(url) {
  try {
    const u = new URL(url);
    return FLOWS.some((f) => {
      const urls = [f.url, ...(f.endpoints?.map((e) => e.url) ?? [])].filter(Boolean);
      return urls.some((x) => new URL(x).host === u.host);
    });
  } catch {
    return false;
  }
}

// IP echo endpoints answer plain text ("1.2.3.4\n"), JSON ({ip},
// {origin}, {ipString}), or Cloudflare trace ("ip=1.2.3.4" line).
// Return the IP only if it actually parses as one — never echo back
// arbitrary response text (e.g. a CDN challenge page) as an "IP".
export function extractIp(data) {
  let candidate = null;
  if (typeof data === 'string') {
    const trace = /^ip=(.+)$/m.exec(data);
    candidate = (trace ? trace[1] : data).trim();
  } else if (data && typeof data === 'object') {
    candidate = data.ip ?? data.origin ?? data.ipString ?? null;
    if (typeof candidate === 'string') candidate = candidate.split(',')[0].trim();
  }
  if (typeof candidate !== 'string') return null;
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(candidate)
    && candidate.split('.').every((o) => Number(o) <= 255);
  const v6 = /^[0-9a-fA-F:]+$/.test(candidate) && candidate.includes(':');
  return v4 || v6 ? candidate : null;
}
