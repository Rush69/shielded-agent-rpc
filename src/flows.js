// Flow Registry — single source of truth for every outbound flow.
// A flow not listed here cannot leave the app through shieldedRequest().

// Networks (v0.4.0, Cemong road-to-100): testnet default, BSC
// mainnet read-only option. No wallet, no signing, no funds on
// either network — eth_blockNumber / eth_getBalance / eth_call /
// eth_getLogs only. Mainnet endpoints verified 2026-12-16 from VM:
// publicnode + bnbchain dataseed 200 + CORS * for eth_blockNumber
// and eth_call WBNB totalSupply; mainnet eth_getLogs is rate-limit
// prone (publicnode -32005 / huge WBNB log volume, dataseed -32005)
// so the mainnet F5 range is 5 blocks and failures stay pending,
// never counted verified.
export const NETWORKS = {
  testnet: {
    id: 'testnet', label: 'BSC testnet', chainId: 97, symbol: 'tBNB',
    sample: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd',
    logContract: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd',
    logRangeBlocks: 20,
    rpcEndpoints: [
      { host: 'bsc-testnet-rpc.publicnode.com', url: 'https://bsc-testnet-rpc.publicnode.com' },
      { host: 'bsc-testnet.bnbchain.org', url: 'https://bsc-testnet.bnbchain.org' },
      { host: 'data-seed-prebsc-1-s1.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545' },
      { host: 'data-seed-prebsc-1-s2.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s2.bnbchain.org:8545' },
    ],
  },
  mainnet: {
    id: 'mainnet', label: 'BSC mainnet (read-only)', chainId: 56, symbol: 'BNB',
    sample: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c',
    logContract: '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c',
    logRangeBlocks: 5,
    rpcEndpoints: [
      { host: 'bsc-rpc.publicnode.com', url: 'https://bsc-rpc.publicnode.com' },
      { host: 'bsc-dataseed.bnbchain.org', url: 'https://bsc-dataseed.bnbchain.org' },
      { host: 'bsc-dataseed1.bnbchain.org', url: 'https://bsc-dataseed1.bnbchain.org' },
      { host: 'bsc-dataseed2.bnbchain.org', url: 'https://bsc-dataseed2.bnbchain.org' },
    ],
  },
};
// Gemini UI: fresh load always defaults to testnet (no persistence).
let currentNetwork = 'testnet';
export function getNetwork() { return NETWORKS[currentNetwork]; }
export function setNetwork(id) {
  if (!NETWORKS[id]) throw new Error(`Unknown network ${id}`);
  currentNetwork = id;
  return NETWORKS[id];
}
// Active public WBNB contract as read-only sample: real balance/activity, no wallet.
export const SAMPLE_WALLET = NETWORKS.testnet.sample;

// F5 query target: WBNB on BSC testnet (chain 97). Verified live
// 2026-12-16: eth_call symbol() -> "WBNB", contract code present,
// ~59 logs per 100 blocks, so a recent-range query returns real
// matches. Public read-only contract; no wallet involved.
export const LOG_CONTRACT = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';
export const LOG_RANGE_BLOCKS = 20;

export const FLOWS = [
  {
    id: 'F1',
    plain: 'Chain status check',
    name: 'BNB Chain RPC (testnet default, mainnet read-only option)',
    // Phone 2026-12-16: F1 shielded timed out at the old 45s cap after a
    // ready tunnel (earlier run ok in 1.1s) — mixnet exit flakiness, not
    // a dead endpoint. Same medicine as F4: declared fallback chain of
    // public BSC testnet RPCs (all verified 2026-12-16: eth_blockNumber
    // 200 + CORS * for the labelled clearnet baseline), sequential
    // attempts, every attempt logged, per-attempt cap 26s shielded (SDK
    // operation timeout ~24s; a 45s cap only delays the fallback), plus
    // one retry of the first endpoint if the whole chain times out.
    purpose: 'Chain state: block number, balance, WBNB totalSupply eth_call (BSC testnet chain 97 default or BSC mainnet chain 56 read-only; 4-endpoint public RPC fallback chain per network, publicnode first, every attempt logged; no signing, no funds)',
    host: 'bsc-testnet-rpc.publicnode.com (+ 3 fallbacks)',
    url: 'https://bsc-testnet-rpc.publicnode.com',
    endpoints: [
      { host: 'bsc-testnet-rpc.publicnode.com', url: 'https://bsc-testnet-rpc.publicnode.com' },
      { host: 'bsc-testnet.bnbchain.org', url: 'https://bsc-testnet.bnbchain.org' },
      { host: 'data-seed-prebsc-1-s1.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545' },
      { host: 'data-seed-prebsc-1-s2.bnbchain.org:8545', url: 'https://data-seed-prebsc-1-s2.bnbchain.org:8545' },
    ],
    endpointsByNetwork: { testnet: NETWORKS.testnet.rpcEndpoints, mainnet: NETWORKS.mainnet.rpcEndpoints },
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
    name: 'Agent LLM call (free keyless endpoint via Nym)',
    // Verified 2026-12-16 from VM: POST text.pollinations.ai/openai
    // 200 + CORS * with no key, OpenAI-shaped chat completion.
    // Third-party free service, no SLA and no model claim: the
    // prompt contains ONLY public chain data already fetched
    // (block/price/log count) plus the task label — never IPs,
    // wallet keys, or personal data. Shielded-only by policy:
    // agent.js refuses to send F3 over the clearnet baseline.
    // If it fails, the deterministic planner summary stands and
    // F3 stays pending, never counted verified.
    purpose: 'LLM agent reasoning over public chain data, routed via Nym mixnet to free keyless endpoints (Kilo AI Gateway anonymous free model primary, verified via Nym 2026-12-19 HTTP 200; text.pollinations.ai fallback — its anonymous tier rejects shared Nym exit IPs with HTTP 400/403, measured 2026-12-18/19; no key bundled, no SLA); prompt is public data only; deterministic planner fallback if it fails',
    host: 'ai-gateway.kilo.ai (+ pollinations fallback)',
    url: 'https://ai-gateway.kilo.ai/api/v1/chat/completions',
    endpoints: [
      { host: 'ai-gateway.kilo.ai', url: 'https://ai-gateway.kilo.ai/api/v1/chat/completions', model: 'liquid/lfm-3-1.7b:free', maxTokens: 1500 },
      { host: 'text.pollinations.ai', url: 'https://text.pollinations.ai/openai', model: 'openai' },
    ],
    attemptTimeoutMs: { shielded: 26000, clearnet: 8000 },
    retryOnceOnTimeout: true,
    validate: (d) => extractLlmText(d) != null,
    method: 'POST',
    route: 'mixnet',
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
    // HTTP 200 with a challenge/garbage body is not IP evidence:
    // without this, F4 counted verified while extractIp returned
    // null (audit 2026-12-17). Only a parseable IP verifies F4.
    validate: (d) => extractIp(d) != null,
    method: 'GET',
    route: 'mixnet',
  },
  {
    id: 'F5',
    // Redefined 2026-12-16 (Today verdict): no keyless explorer API
    // exists for chain 97 (BscScan V1 deprecated, Etherscan V2 free
    // tier excludes 97), so F5 is NOT an explorer lookup. It is a
    // shielded eth_getLogs query against the WBNB testnet contract
    // over the latest 20 blocks (v0.4.18: shrunk from 100 after
    // phone runs hit RPC -32005 limit exceeded; ~59 logs/100
    // blocks means 20 still returns real matches) — narrower
    // claim, verifiable
    // without a key, counted verified only after a successful
    // Nym-routed query. Verified live 2026-12-16 (clearnet probe):
    // publicnode serves address-filtered eth_getLogs (59 logs/100
    // blocks) but rejects unfiltered queries; bnbchain data-seed
    // endpoints answer JSON-RPC -32005 "limit exceeded" for
    // eth_getLogs (dataseed log query disabled, fails even at
    // 1-block range). v0.4.19: log-query attempts go to publicnode
    // ONLY — walking doomed bnbchain fallbacks masked publicnode's
    // own answer and wasted shielded attempts. The eth_blockNumber
    // anchor keeps the 4-endpoint chain. Range from-to is in every
    // log-query log detail, success or failure.
    // Phone 2026-12-16 20:55: clearnet baseline Failed to fetch on
    // every endpoint fast, although CSP allowlisted all hosts and
    // CORS * verified from VM — so the chain gained a 443 bnbchain
    // host (no :8545) and the gateway retries once after a transient
    // network error, not only after a timeout.
    // Two requests per run, both logged as F5: eth_blockNumber to
    // anchor the range, then eth_getLogs for the latest 20 blocks.
    plain: 'Event log query',
    name: 'BNB Chain event log query (testnet 20 blocks / mainnet 5 blocks)',
    purpose: 'Routing: executed via Nym mixnet. Shielded eth_getLogs on-chain log lookup (not an explorer): scans the latest 20 blocks on testnet / 5 blocks on mainnet read-only (a block range, not the latest matching log entries; mainnet range is small because WBNB mainnet log volume + public rate limits) for WBNB contract logs; match count is however many logs fall in that range. Evidence status VERIFIED \u2014 NYM SUCCESS only after a successful mixnet eth_getLogs response; the eth_blockNumber anchor alone never verifies F5 (anchor: 4-endpoint public RPC fallback chain; eth_getLogs log query: publicnode only — the only keyless endpoint verified serving eth_getLogs, bnbchain dataseed eth_getLogs is disabled and not counted as a log fallback; range from-to blocks shown in every log-query log detail)',
    host: 'bsc-testnet-rpc.publicnode.com (log query; anchor + 3 fallbacks)',
    url: 'https://bsc-testnet-rpc.publicnode.com',
    endpoints: NETWORKS.testnet.rpcEndpoints,
    endpointsByNetwork: { testnet: NETWORKS.testnet.rpcEndpoints, mainnet: NETWORKS.mainnet.rpcEndpoints },
    logEndpointsByNetwork: {
      testnet: [NETWORKS.testnet.rpcEndpoints[0]],
      mainnet: [NETWORKS.mainnet.rpcEndpoints[0]],
    },
    attemptTimeoutMs: { shielded: 26000, clearnet: 8000 },
    retryOnceOnTimeout: true,
    // Step 1 (eth_blockNumber): hex result. Step 2 (eth_getLogs):
    // array of log objects. A JSON-RPC error body (e.g. -32005
    // limit exceeded) is neither — HTTP 200 alone never verifies.
    validate: (d) => (typeof d?.result === 'string' && /^0x[0-9a-fA-F]+$/.test(d.result))
      || (Array.isArray(d?.result) && d.result.every((l) => /^0x[0-9a-fA-F]+$/.test(l?.blockNumber || '')
        && /^0x[0-9a-fA-F]{40}$/.test(l?.address || ''))),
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
      const urls = [f.url, ...(f.endpoints?.map((e) => e.url) ?? []), ...Object.values(f.endpointsByNetwork ?? {}).flat().map((e) => e.url)].filter(Boolean);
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
  // Strict IPv6 via URL parser: a loose hex/colon regex accepted
  // junk like '::::' and '1:2:3' as an IP (audit 2026-12-17).
  let v6 = false;
  if (candidate.includes(':')) {
    try { v6 = new URL(`http://[${candidate}]`).hostname.length > 2; } catch { v6 = false; }
  }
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

// OpenAI-shaped chat completion -> assistant text, or null.
// Never echo arbitrary bodies as an LLM answer.
export function extractLlmText(data) {
  const t = data?.choices?.[0]?.message?.content;
  return typeof t === 'string' && t.trim() ? t.trim().slice(0, 600) : null;
}
