// Flow Registry — single source of truth for every outbound flow.
// A flow not listed here cannot leave the app through shieldedRequest().

// Active public testnet contract (WBNB) as read-only sample: real balance/activity, no wallet.
export const SAMPLE_WALLET = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';

// F5 query target: WBNB on BSC testnet (chain 97). Verified live
// 2026-12-16: eth_call symbol() -> "WBNB", contract code present,
// ~59 logs per 100 blocks, so a recent-range query returns real
// matches. Public read-only contract; no wallet involved.
export const LOG_CONTRACT = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';
export const LOG_RANGE_BLOCKS = 100;

export const FLOWS = [
  {
    id: 'F1',
    plain: 'Chain status check',
    name: 'BSC testnet RPC',
    // Phone 2026-12-16: F1 shielded timed out at the old 45s cap after a
    // ready tunnel (earlier run ok in 1.1s) — mixnet exit flakiness, not
    // a dead endpoint. Same medicine as F4: declared fallback chain of
    // public BSC testnet RPCs (all verified 2026-12-16: eth_blockNumber
    // 200 + CORS * for the labelled clearnet baseline), sequential
    // attempts, every attempt logged, per-attempt cap 26s shielded (SDK
    // operation timeout ~24s; a 45s cap only delays the fallback), plus
    // one retry of the first endpoint if the whole chain times out.
    purpose: 'Chain state: block number, balance, contract reads (chain 97; 4-endpoint public RPC fallback chain, publicnode first, across providers/ports, every attempt logged)',
    host: 'bsc-testnet-rpc.publicnode.com (+ 3 fallbacks)',
    url: 'https://bsc-testnet-rpc.publicnode.com',
    endpoints: [
      { host: 'bsc-testnet-rpc.publicnode.com', url: 'https://bsc-testnet-rpc.publicnode.com' },
      { host: 'bsc-testnet.bnbchain.org', url: 'https://bsc-testnet.bnbchain.org' },
      { host: 'data-seed-prebsc-1-s1.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545' },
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
    plain: 'BNB price',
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
    plain: 'Agent LLM call',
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
    plain: 'IP comparison',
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
    // Redefined 2026-12-16 (Today verdict): no keyless explorer API
    // exists for chain 97 (BscScan V1 deprecated, Etherscan V2 free
    // tier excludes 97), so F5 is NOT an explorer lookup. It is a
    // shielded eth_getLogs query against the WBNB testnet contract
    // over the latest 100 blocks — narrower claim, verifiable
    // without a key, counted verified only after a successful
    // Nym-routed query. Verified live 2026-12-16 (clearnet probe):
    // publicnode serves address-filtered eth_getLogs (59 logs/100
    // blocks) but rejects unfiltered queries; bnbchain data-seed
    // endpoints answer JSON-RPC -32005 "limit exceeded" for
    // eth_getLogs — they stay declared fallbacks and their error
    // bodies are logged invalid-response, never counted verified.
    // Phone 2026-12-16 20:55: clearnet baseline Failed to fetch on
    // every endpoint fast, although CSP allowlisted all hosts and
    // CORS * verified from VM — so the chain gained a 443 bnbchain
    // host (no :8545) and the gateway retries once after a transient
    // network error, not only after a timeout.
    // Two requests per run, both logged as F5: eth_blockNumber to
    // anchor the range, then eth_getLogs for [latest-100, latest].
    plain: 'Event log query',
    name: 'BNB Chain Testnet event log query',
    purpose: 'Routing: executed via Nym mixnet. Shielded eth_getLogs on-chain log lookup (not an explorer): scans the latest 100 blocks (a block range, not the latest 100 matching log entries) for WBNB testnet contract logs; match count is however many logs fall in that range. Evidence status VERIFIED \u2014 NYM SUCCESS only after a successful mixnet eth_getLogs response; the eth_blockNumber anchor alone never verifies F5 (4-endpoint public RPC fallback chain, publicnode first — the only keyless endpoint verified serving eth_getLogs — plus a 443 bnbchain host, every attempt logged)',
    host: 'bsc-testnet-rpc.publicnode.com (+ 3 fallbacks)',
    url: 'https://bsc-testnet-rpc.publicnode.com',
    endpoints: [
      { host: 'bsc-testnet-rpc.publicnode.com', url: 'https://bsc-testnet-rpc.publicnode.com' },
      { host: 'bsc-testnet.bnbchain.org', url: 'https://bsc-testnet.bnbchain.org' },
      { host: 'data-seed-prebsc-1-s1.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545' },
      { host: 'data-seed-prebsc-1-s2.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s2.bnbchain.org:8545' },
    ],
    attemptTimeoutMs: { shielded: 26000, clearnet: 8000 },
    retryOnceOnTimeout: true,
    // Step 1 (eth_blockNumber): hex result. Step 2 (eth_getLogs):
    // array of log objects. A JSON-RPC error body (e.g. -32005
    // limit exceeded) is neither — HTTP 200 alone never verifies.
    validate: (d) => (typeof d?.result === 'string' && /^0x[0-9a-fA-F]+$/.test(d.result))
      || (Array.isArray(d?.result) && d.result.every((l) => typeof l?.blockNumber === 'string' && typeof l?.address === 'string')),
    method: 'POST',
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
