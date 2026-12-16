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
    // Verified 2026-12-16: api.ipify.org timed out 4/4 through one mixnet
    // exit (SDK "operation timed out" at ~24s, tunnel then died) while
    // working in 0.8s through another. Echo reliability is exit-dependent,
    // so F4 declares a fallback chain; every attempt is logged. All three
    // endpoints were verified through the mixnet and send CORS * for the
    // labelled clearnet baseline.
    purpose: 'Source-IP evidence: what the destination sees (fallback chain: exit-dependent echo reliability, every attempt logged)',
    host: 'icanhazip.com (+ checkip.amazonaws.com, api.ipify.org fallbacks)',
    url: 'https://icanhazip.com/',
    endpoints: [
      { host: 'icanhazip.com', url: 'https://icanhazip.com/' },
      { host: 'checkip.amazonaws.com', url: 'https://checkip.amazonaws.com/' },
      { host: 'api.ipify.org', url: 'https://api.ipify.org?format=json' },
    ],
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

// IP echo endpoints answer plain text ("1.2.3.4\n") or JSON ({ip}).
// Return the IP only if it actually parses as one — never echo back
// arbitrary response text (e.g. a CDN challenge page) as an "IP".
export function extractIp(data) {
  const candidate = typeof data === 'string' ? data.trim() : data?.ip;
  if (typeof candidate !== 'string') return null;
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(candidate)
    && candidate.split('.').every((o) => Number(o) <= 255);
  const v6 = /^[0-9a-fA-F:]+$/.test(candidate) && candidate.includes(':');
  return v4 || v6 ? candidate : null;
}
