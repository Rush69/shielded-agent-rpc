// Flow Registry — single source of truth for every outbound flow.
// A flow not listed here cannot leave the app through shieldedRequest().

export const SAMPLE_WALLET = '0x0000000000000000000000000000000000000000';

export const FLOWS = [
  {
    id: 'F1',
    name: 'BSC testnet RPC',
    // Phone 2026-12-16: F1 shielded timed out at the old 45s cap after a
    // ready tunnel (earlier run ok in 1.1s) — mixnet exit flakiness, not
    // a dead endpoint. Same medicine as F4: declared fallback chain of
    // public BSC testnet RPCs (all verified 2026-12-16: eth_blockNumber
    // 200 + CORS * for the labelled clearnet baseline), sequential
    // attempts, every attempt logged, per-attempt cap 26s shielded (SDK
    // operation timeout ~24s; a 45s cap only delays the fallback), plus
    // one retry of the first endpoint if the whole chain times out.
    purpose: 'Chain state: block number, balance, contract reads (chain 97; 3-endpoint public RPC fallback chain across providers/ports, every attempt logged)',
    host: 'data-seed-prebsc-1-s1.bnbchain.org:8545 (+ 2 fallbacks)',
    url: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
    endpoints: [
      { host: 'data-seed-prebsc-1-s1.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545' },
      { host: 'bsc-testnet-rpc.publicnode.com', url: 'https://bsc-testnet-rpc.publicnode.com' },
      { host: 'data-seed-prebsc-1-s2.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s2.bnbchain.org:8545' },
    ],
    attemptTimeoutMs: { shielded: 26000, clearnet: 8000 },
    retryOnceOnTimeout: true,
    // HTTP 200 with a JSON-RPC error body is not a successful read.
    validate: (d) => typeof d?.result === 'string' && /^0x[0-9a-fA-F]+$/.test(d.result),
    method: 'POST',
    route: 'mixnet',
  },
  {
    id: 'F2',
    name: 'BNB price',
    // Fallback chain verified 2026-12-16 (200 + CORS): CoinGecko,
    // Coinbase spot, Kraken ticker. Binance public API rejected (451
    // restricted location). Response shapes differ per provider;
    // extractBnbUsd() normalizes, validate() rejects shapeless bodies.
    purpose: 'BNB/USD spot price for agent summaries (3-provider fallback chain: CoinGecko, Coinbase, Kraken; every attempt logged)',
    host: 'api.coingecko.com (+ 2 fallbacks)',
    url: 'https://api.coingecko.com/api/v3/simple/price?ids=binancecoin&vs_currencies=usd',
    endpoints: [
      { host: 'api.coingecko.com', url: 'https://api.coingecko.com/api/v3/simple/price?ids=binancecoin&vs_currencies=usd' },
      { host: 'api.coinbase.com', url: 'https://api.coinbase.com/v2/prices/BNB-USD/spot' },
      { host: 'api.kraken.com', url: 'https://api.kraken.com/0/public/Ticker?pair=BNBUSD' },
    ],
    attemptTimeoutMs: { shielded: 26000, clearnet: 8000 },
    retryOnceOnTimeout: true,
    validate: (d) => extractBnbUsd(d) != null,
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
    // Phone 2026-12-16 17:10: F1/F2 shielded ok on a tunnel, then all
    // six F4 endpoints timed out on the same tunnel — exit died
    // mid-session (or echo hosts blocked after earlier requests).
    // Endpoint fallback cannot rescue a dead exit, so F4 gets the
    // same medicine as F1/F2/F5: one retry of the first endpoint
    // after a full tunnel rebuild if the whole chain times out.
    retryOnceOnTimeout: true,
    method: 'GET',
    route: 'mixnet',
  },
  {
    id: 'F5',
    name: 'Explorer lookup',
    // Verified 2026-12-16: BscScan V1 answers HTTP 200 with
    // status NOTOK "deprecated V1 endpoint", and Etherscan API V2
    // answers HTTP 200 "Free API access is not supported for this
    // chain" for chain 97. Both are in the chain so attempts are
    // logged honestly, but validate() refuses to count either body
    // as a verified explorer read — F5 stays pending until a keyed
    // or keyless explorer API for chain 97 exists. HTTP 200 alone
    // must never mark this flow verified.
    purpose: 'Explorer API: recent transactions for the sample wallet (BscScan V1 deprecated + Etherscan V2 free tier excludes chain 97 — attempts logged, stays pending honestly)',
    host: 'api-testnet.bscscan.com (+ 1 fallback)',
    url: `https://api-testnet.bscscan.com/api?module=account&action=txlist&address=${SAMPLE_WALLET}&page=1&offset=5&sort=desc`,
    endpoints: [
      { host: 'api-testnet.bscscan.com', url: `https://api-testnet.bscscan.com/api?module=account&action=txlist&address=${SAMPLE_WALLET}&page=1&offset=5&sort=desc` },
      { host: 'api.etherscan.io', url: `https://api.etherscan.io/v2/api?chainid=97&module=account&action=txlist&address=${SAMPLE_WALLET}&page=1&offset=5&sort=desc` },
    ],
    attemptTimeoutMs: { shielded: 26000, clearnet: 8000 },
    retryOnceOnTimeout: true,
    validate: (d) => Array.isArray(d?.result),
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

// BNB/USD from any F2 provider shape: CoinGecko {binancecoin:{usd}},
// Coinbase {data:{amount}}, Kraken {result:{BNBUSD:{c:[price,...]}}}.
// Returns a positive finite number or null — never a guessed price.
export function extractBnbUsd(data) {
  const raw = data?.binancecoin?.usd
    ?? data?.data?.amount
    ?? data?.result?.BNBUSD?.c?.[0]
    ?? null;
  const n = typeof raw === 'number' ? raw : Number(raw);
  return Number.isFinite(n) && n > 0 ? n : null;
}
