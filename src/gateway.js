// Single egress gateway + Leak Guard.
//
// Honest framing (GPT review):
// - shieldedRequest() is the only supported network interface for app flows.
// - Leak Guard DETECTS direct fetch/XHR/beacon attempts outside the gateway
//   and logs them. Detection is not prevention.
// - Prevention in the browser comes from the Content-Security-Policy in
//   index.html (connect-src allowlist). CSP is destination-based, not
//   transport-aware.
// - Neither layer protects against arbitrary malicious code, extensions,
//   or a compromised runtime. The Threat Model tab says this plainly.

import { flowById, isDeclaredUrl, getNetwork } from './flows.js';

let mixFetchFn = null;
let disconnectFn = null;
// Phone 2026-12-16 17:33: rebuild generations 9/10 failed in
// 0.7-0.9s with "tunnel already initialised; setupMixTunnel can
// only be called once per WASM module instance". The SDK owns a
// singleton worker/WASM per module instance and disconnect makes
// it unusable until page reload, so EVERY setup attempt (first,
// retry, rebuild) must run on a fresh module instance. The built
// mix-runtime chunk is re-imported under ?gen=N, which the browser
// evaluates as a new module with a new worker/WASM; the ~18 MB
// worker parts keep their URLs and stay HTTP-cached.
let moduleSerial = 0;

export function freshMixModuleUrl(serial, base = import.meta.url) {
  return new URL(`./mix-runtime.js?gen=${serial}`, base).href;
}

async function loadFreshMixModule(serial) {
  if (serial === 1) {
    return import(/* viteChunkName: "mix-runtime" */ './mix-runtime.js');
  }
  try {
    return await import(/* @vite-ignore */ freshMixModuleUrl(serial));
  } catch {
    // Dev server / unexpected layout: fall back to the bundled
    // import. If that instance was already initialised, setup
    // fails honestly below — never a clearnet path.
    return import(/* viteChunkName: "mix-runtime" */ './mix-runtime.js');
  }
}
// P0 reliability (GPT v0.2.4 review): tunnel lifecycle is
// single-flight with a generation counter. Concurrent callers share
// one connect/recovery instead of failing fast or triggering
// parallel rebuilds, and a failure from an old generation can never
// degrade or rebuild a newer tunnel that already recovered.
let tunnelGeneration = 0;
let tunnelPromise = null;
const lastOkHost = new Map(); // flowId -> host that last answered; start there next call
let insideGateway = false; // gateway-initiated fetches are declared, not bypass
let tunnelState = 'idle'; // idle | connecting | ready | degraded | recovering | failed
const log = [];
const listeners = new Set();
const tunnelListeners = new Set();

// Plain-language tunnel status (Today review): always say whether the
// next request will actually be shielded. Never imply protection that
// is not in place yet.
export const TUNNEL_COPY = {
  idle: 'Tunnel idle · no request is using Nym',
  connecting: 'Connecting to Nym · shielded request not sent yet',
  ready: 'Nym route ready · next request will be shielded',
  degraded: 'Nym route degraded · last shielded request timed out; recovery runs before the next shielded request, no clearnet fallback',
  recovering: 'Recovering Nym route · shielded request not sent yet, no clearnet fallback',
  failed: 'Nym connection failed · shielded request not sent, no clearnet fallback. Retry shielded',
};

// Bounded retry backoff with jitter: 0.5s, 1s, 2s, 4s cap, plus up
// to 0.5s jitter. Bounded so a demo failure stays legible and finite;
// jitter so simultaneous failures do not retry in lockstep.
export function retryDelayMs(attempt, rand = Math.random) {
  return Math.min(4000, 500 * 2 ** attempt) + rand() * 500;
}

export function isStaleGeneration(attemptGeneration, currentGeneration) {
  return attemptGeneration != null && attemptGeneration < currentGeneration;
}

export function getTunnelGeneration() {
  return tunnelGeneration;
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error('aborted')); return; }
    const t = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => { clearTimeout(t); reject(new Error('aborted')); }, { once: true });
  });
}

// A timeout on the current generation marks the route DEGRADED (not
// ready, not yet failed): the next shielded request recovers first.
// A stale-generation timeout is evidence about a dead tunnel only —
// it must not degrade the tunnel that replaced it.
export function markTunnelDegraded(attemptGeneration) {
  if (isStaleGeneration(attemptGeneration, tunnelGeneration)) return false;
  if (tunnelState !== 'ready') return false;
  setTunnelState('degraded');
  emit({ kind: 'tunnel', flowId: 'X2', route: 'infrastructure', status: 'degraded', latencyMs: 0, at: new Date().toISOString(), generation: tunnelGeneration, detail: `Tunnel generation ${tunnelGeneration} degraded after shielded timeout; recovery before next shielded request, no clearnet fallback` });
  return true;
}

export function onTunnelState(fn) {
  tunnelListeners.add(fn);
  return () => tunnelListeners.delete(fn);
}

function setTunnelState(next) {
  tunnelState = next;
  for (const fn of tunnelListeners) fn(next);
}

export function onLog(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function emit(entry) {
  log.push(entry);
  for (const fn of listeners) fn(entry, log);
}

export function getLog() {
  return [...log];
}

export function getTunnelState() {
  return tunnelState;
}

// Retry means a FRESH gateway (Gemini wait UX): arming this makes the
// next shielded request rebuild the tunnel on a fresh runtime
// instance — new gateway selection — even if the current tunnel
// still claims ready. Consumed by exactly one shielded request, so
// a multi-request task (F1 block + balance) rebuilds once, not per
// request. Never a clearnet path.
let freshGatewayArmed = false;
export function armFreshGateway() {
  freshGatewayArmed = true;
}

// --- Dynamic gateway pinning (fix/wss-gateway-pinning) ---------------------
// Static CSP allows only 8 exact entry-gateway wss origins (no wss:
// scheme), so arbitrary direct WebSocket is CSP-blocked from page load.
// Pinning at load narrows to the subset still listed in topology; a
// later CSP meta can only narrow (intersection), never widen.
// we fetch the Nym topology (validator host already in CSP), pick a small
// set of entry gateways with a hostname + wss port, inject ONE extra CSP
// meta allowing only those exact wss://host:port origins, and pass the
// chosen gateway identity as preferredGateway (verified: SDK registers
// with exactly that gateway). Browsers enforce the intersection of all
// CSP metas and a meta can never widen an earlier one, so rotation stays
// inside the pinned set; if every pinned gateway fails, a page reload
// picks a fresh set — stated in the log, never a silent wss: fallback.
// Topology fetch failure is fail-closed: shielded request not sent.
export const TOPOLOGY_URL = 'https://validator.nymtech.net/api/v2/nym-nodes/described';
export const GATEWAY_PIN_COUNT = 5;
export const STATIC_PINNED_GATEWAY_HOSTS = [
  'gw-de-02.nym.aethergate.org', 'gw-nl-03.nym.aethergate.org',
  'gw-fr-02.nym.aethergate.org', 'gateway9.lunardao.net',
  'nym-exit.ro-23.lunardao.net', 'exit-node.finland-13.nym.cat',
  'gw2.nymers.com', 'exits-nl-10.aurorasky.org',
];
const NYM_TOPOLOGY_HOSTS = [
  'https://validator.nymtech.net', 'https://rpc.nymtech.net',
  'https://nym-frontdoor.vercel.app', 'https://nym-frontdoor.global.ssl.fastly.net',
  'https://nymvpn-frontdoor.global.ssl.fastly.net', 'https://cdn1.media-platform.net',
  'https://nymvpn.com', 'https://edge1.streaming-gateway.com',
  'https://nym-statistics-api.nymtech.cc', 'https://9.9.9.9',
  'https://1.1.1.1', 'https://8.8.8.8',
];
const DECLARED_HTTPS_HOSTS = [
  'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
  'https://data-seed-prebsc-1-s2.bnbchain.org:8545',
  'https://bsc-testnet-rpc.publicnode.com', 'https://bsc-testnet.bnbchain.org',
  'https://bsc-rpc.publicnode.com', 'https://bsc-dataseed.bnbchain.org',
  'https://bsc-dataseed1.bnbchain.org', 'https://bsc-dataseed2.bnbchain.org',
  'https://text.pollinations.ai', 'https://ai-gateway.kilo.ai',
  'https://api.coingecko.com', 'https://api.coinbase.com',
  'https://api.kraken.com', 'https://icanhazip.com',
  'https://checkip.amazonaws.com', 'https://api.ipify.org',
  'https://httpbin.org', 'https://jsonip.com', 'https://www.cloudflare.com',
];
let pinnedGateways = null;
let pinningPromise = null;
let gatewayCursor = 0;
export function getPinnedGateways() { return pinnedGateways ? [...pinnedGateways] : null; }

export function selectGatewayCandidates(data, rand = Math.random, count = GATEWAY_PIN_COUNT, allowlist = STATIC_PINNED_GATEWAY_HOSTS) {
  const seen = new Set();
  const cands = [];
  for (const node of data?.data ?? []) {
    const d = node?.description ?? {};
    const host = d.host_information?.hostname;
    const identity = d.host_information?.keys?.ed25519;
    const port = d.mixnet_websockets?.wss_port;
    if (d.declared_role?.entry !== true) continue;
    if (allowlist && !allowlist.includes(host)) continue;
    if (typeof host !== 'string' || !/^[a-z0-9.-]+$/i.test(host) || seen.has(host)) continue;
    if (typeof identity !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{32,64}$/.test(identity)) continue;
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
    seen.add(host);
    cands.push({ host, identity, port, wssOrigin: `wss://${host}:${port}` });
  }
  for (let i = cands.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rand() * (i + 1));
    [cands[i], cands[j]] = [cands[j], cands[i]];
  }
  return cands.slice(0, count);
}

export function gatewayPinningCsp(gateways) {
  const wss = (gateways ?? []).map((gw) => gw.wssOrigin).join(' ');
  return `connect-src 'self' ${DECLARED_HTTPS_HOSTS.join(' ')} ${NYM_TOPOLOGY_HOSTS.join(' ')}${wss ? ` ${wss}` : ''}`;
}

export async function ensureGatewayPinning({ fetchFn = null, doc = typeof document !== 'undefined' ? document : null, rand = Math.random } = {}) {
  if (pinnedGateways) return pinnedGateways;
  if (pinningPromise) return pinningPromise;
  pinningPromise = (async () => {
    const doFetch = fetchFn ?? ((...args) => fetch(...args));
    insideGateway = true;
    let data;
    try {
      const res = await doFetch(TOPOLOGY_URL, { signal: AbortSignal.timeout(20000) });
      if (!res.ok) throw new Error(`topology HTTP ${res.status}`);
      data = await res.json();
    } finally { insideGateway = false; }
    const gateways = selectGatewayCandidates(data, rand);
    if (gateways.length === 0) throw new Error('no statically pinned entry gateway still listed in topology; release update needed');
    if (doc && !doc.getElementById('csp-gateway-pinning')) {
      const meta = doc.createElement('meta');
      meta.httpEquiv = 'Content-Security-Policy';
      meta.content = gatewayPinningCsp(gateways);
      meta.id = 'csp-gateway-pinning';
      doc.head.appendChild(meta);
    }
    pinnedGateways = gateways;
    emit({ kind: 'enforcement', flowId: null, route: 'infrastructure', status: 'gateway-pinned', latencyMs: 0, at: new Date().toISOString(), detail: `Gateway pinning: CSP allows only ${gateways.length} exact entry-gateway wss origins (${gateways.map((gw) => gw.wssOrigin).join(', ')}); arbitrary wss is CSP-blocked. Rotation stays inside this set; reload picks a fresh set.` });
    return gateways;
  })();
  try { return await pinningPromise; } finally { pinningPromise = null; }
}

export async function nextPinnedGateway(opts = {}) {
  const gateways = await ensureGatewayPinning(opts);
  const gw = gateways[gatewayCursor % gateways.length];
  gatewayCursor += 1;
  return gw;
}

// Hard bound on tunnel setup (phone 2026-12-19: retry stuck at
// Step 2 for 862.3s; fresh session setup generation 2 took
// 484.4s with describe-nodes timeout). The old 60s race covered
// only setupMixTunnel() itself — module load (~18 MB runtime)
// and any SDK bootstrap before it were uncapped. The whole
// setup (disconnect + module load + setupMixTunnel, all bounded
// attempts together) now races one deadline; on expiry the
// generation is invalidated so a zombie setup can never claim
// ready later or block the next retry. Fail-closed: request not
// sent, no clearnet fallback.
export const TUNNEL_SETUP_TIMEOUT_MS = 100000;

function invalidateTunnelGeneration(reason) {
  tunnelGeneration += 1;
  tunnelPromise = null;
  mixFetchFn = null;
  disconnectFn = null;
  setTunnelState('failed');
  emit({ kind: 'tunnel', flowId: 'X2', route: 'infrastructure', status: 'failed', latencyMs: 0, at: new Date().toISOString(), generation: tunnelGeneration, detail: `${reason}. Stale setup result will be discarded; shielded request not sent, no clearnet fallback.` });
}

// Per-attempt cap enforced by racing, not by AbortSignal alone:
// phone 2026-12-16, a mixFetch attempt ran 104.4s despite a 26s
// AbortSignal cap — the SDK does not reliably honour the signal, so
// the cap must bound the gateway's wait itself. The underlying
// tunnel request may still finish later; its result is discarded
// and never counted. A tunnel rebuild (retry path) kills zombies.
export function withAttemptCap(promise, capMs, signal) {
  let timer;
  const cap = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(
      `signal timed out after ${Math.round(capMs / 1000)}s (per-attempt cap enforced in gateway)`)), capMs);
  });
  const racers = [promise, cap];
  if (signal) {
    racers.push(new Promise((_, reject) => {
      if (signal.aborted) reject(new Error('aborted'));
      else signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
    }));
  }
  return Promise.race(racers).finally(() => clearTimeout(timer));
}

// Cancel must stop the WAITING immediately (phone 2026-12-16
// 21:23: Cancel looked dead during Judge demo Step 2). The SDK
// setup itself cannot be aborted, so the caller's wait races the
// abort signal and detaches; the single-flight setup may finish
// in the background and become ready (or fail honestly), but the
// cancelled run returns now and sends nothing.
function waitOrAbort(promise, signal) {
  if (!signal) return promise;
  if (signal.aborted) return Promise.resolve(false);
  return Promise.race([
    promise,
    new Promise((resolve) => signal.addEventListener('abort', () => {
      // Cancel discards the in-flight setup (phone 2026-12-19):
      // invalidate its generation so its late result is ignored
      // and the next retry starts a genuinely fresh generation
      // instead of re-joining a zombie single-flight promise.
      if (tunnelPromise === promise && tunnelState !== 'ready') {
        invalidateTunnelGeneration('Tunnel setup cancelled by user');
      }
      resolve(false);
    }, { once: true })),
  ]);
}

export async function ensureTunnel(onStage, { rebuild = false, forGeneration = null, setup = null, loadModule = null, disconnectTimeoutMs = 5000, signal = null, setupTimeoutMs = TUNNEL_SETUP_TIMEOUT_MS } = {}) {
  if (signal?.aborted) return false;
  // Stale failure asking for recovery after a newer tunnel already
  // recovered: nothing to rebuild.
  if (rebuild && tunnelState === 'ready' && isStaleGeneration(forGeneration, tunnelGeneration)) return true;
  if (tunnelState === 'ready' && !rebuild) return true;
  // Single-flight: every concurrent connect/recovery caller awaits
  // the same operation. Five simultaneous failures trigger ONE
  // rebuild, never five.
  if (tunnelPromise) return waitOrAbort(tunnelPromise, signal);
  const recovering = rebuild || tunnelState === 'degraded' || tunnelState === 'failed';
  let boundedRef = null;
  tunnelGeneration += 1;
  const generation = tunnelGeneration;
  tunnelPromise = (async () => {
    const started = Date.now();
    try {
      if (recovering && (mixFetchFn || disconnectFn)) {
        onStage?.('Recovering Nym route · rebuilding tunnel on a fresh runtime instance, shielded request not sent yet');
        // Disconnect is best-effort and capped: a dead exit must
        // not hang recovery. The old module instance is abandoned
        // either way; setup below runs on a fresh one.
        let disconnectTimer;
        try {
          await Promise.race([
            disconnectFn?.(),
            new Promise((resolve) => { disconnectTimer = setTimeout(resolve, disconnectTimeoutMs); }),
          ]);
        } catch { /* setup below is the test */ } finally { clearTimeout(disconnectTimer); }
        mixFetchFn = null;
        disconnectFn = null;
        emit({ kind: 'tunnel', flowId: 'X2', route: 'infrastructure', status: 'rebuilding', latencyMs: 0, at: new Date().toISOString(), generation, detail: `Tunnel rebuild, generation ${generation}, fresh WASM module instance (setupMixTunnel is once-only per instance; declared infrastructure exception)` });
      }
      setTunnelState(recovering ? 'recovering' : 'connecting');
      // Two bounded setup attempts: bootstrap failures (e.g. Nym API
      // query error, phone 2026-12-16) are often transient and fail
      // fast. Jittered pause between attempts; never a clearnet path.
      let lastError = null;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        try {
          if (attempt > 0) {
            const delay = retryDelayMs(attempt - 1);
            onStage?.(`Retrying Nym tunnel setup in ${(delay / 1000).toFixed(1)}s (bounded retry with jitter)`);
            await sleep(delay);
          }
          if (setup) {
            const r = await setup(generation, attempt);
            if (generation !== tunnelGeneration) return false; // cancelled/superseded: discard
            mixFetchFn = r.mixFetch;
            disconnectFn = r.disconnectMixTunnel;
          } else {
            // Fresh module instance per attempt: a failed setup
            // (API query error, timeout) has already consumed the
            // instance's one setupMixTunnel call, so retrying on
            // the same instance fails instantly as "already
            // initialised" — the generation 9/10 phone failure.
            moduleSerial += 1;
            const serial = moduleSerial;
            if (serial === 1) onStage?.('Downloading shielded runtime · ~18 MB (first shielded request only)');
            insideGateway = true;
            let mod;
            try {
              const gw = await nextPinnedGateway();
              onStage?.(`Pinned entry gateway ${gw.host} · arbitrary wss CSP-blocked`);
              mod = loadModule ? await loadModule(serial) : await loadFreshMixModule(serial);
              onStage?.('Initializing and connecting to Nym · shielded request not sent yet');
              // Clear the 60s timer when setup settles: an uncleared
              // timer kept the test process alive ~60s after all
              // tests passed (audit 2026-12-17).
              let setupTimer;
              try {
                await Promise.race([
                  mod.setupMixTunnel({ forceTls: true, preferredGateway: gw.identity, clientId: 'shielded-v0422-pinned' }),
                  new Promise((_, reject) => {
                    setupTimer = setTimeout(
                      () => reject(new Error(`Nym tunnel setup timed out after ${Math.round(setupTimeoutMs/1000)}s (hard cap incl. module load/describe nodes)`)), setupTimeoutMs);
                  }),
                ]);
              } finally { clearTimeout(setupTimer); }
            } finally { insideGateway = false; }
            // Only a successful setup installs its functions; a
            // failed instance is discarded, never reused. A stale
            // generation (cancelled/timed out) installs nothing.
            if (generation !== tunnelGeneration) return false;
            mixFetchFn = mod.mixFetch;
            disconnectFn = mod.disconnectMixTunnel;
          }
          lastError = null;
          break;
        } catch (e) {
          lastError = e;
          // A 60s setup timeout is not a fast transient; do not stack
          // a second minute on top of it.
          if (Date.now() - started > 20000) break;
        }
      }
      if (lastError) throw lastError;
      if (generation !== tunnelGeneration) return false; // superseded; do not claim ready
      setTunnelState('ready');
      emit({ kind: 'tunnel', flowId: 'X2', route: 'infrastructure', status: 'ready', latencyMs: Date.now() - started, at: new Date().toISOString(), generation, detail: `Tunnel setup, generation ${generation} (declared infrastructure exception)` });
      return true;
    } catch (e) {
      if (generation === tunnelGeneration) {
        setTunnelState('failed');
        emit({ kind: 'tunnel', flowId: 'X2', route: 'infrastructure', status: 'failed', latencyMs: Date.now() - started, at: new Date().toISOString(), generation, detail: `Generation ${generation}: ${String(e?.message || e)}. Shielded request not sent; no clearnet fallback.` });
      }
      return false;
    } finally {
      if (tunnelPromise === operation || tunnelPromise === boundedRef) tunnelPromise = null;
    }
  })();
  const operation = tunnelPromise;
  // One hard deadline for the WHOLE setup operation. On expiry:
  // invalidate the generation (zombie result discarded, next
  // retry is a fresh generation), fail closed, stop waiting.
  let deadlineTimer;
  const bounded = Promise.race([
    operation,
    new Promise((resolve) => {
      deadlineTimer = setTimeout(() => {
        if ((tunnelPromise === operation || tunnelPromise === boundedRef) && generation === tunnelGeneration) {
          invalidateTunnelGeneration(`Nym tunnel setup timed out after ${Math.round(setupTimeoutMs / 1000)}s (hard cap incl. module load/describe nodes)`);
        }
        resolve(false);
      }, setupTimeoutMs);
    }),
  ]).finally(() => clearTimeout(deadlineTimer));
  boundedRef = bounded;
  tunnelPromise = bounded;
  return waitOrAbort(bounded, signal);
}

// JSON-RPC / provider error from an invalid or HTTP-error body,
// kept in the log detail so an invalid-response is diagnosable
// (rate-limit -32005 at a shared Nym exit looks nothing like a
// tunnel failure). Message is truncated and IP-shaped strings are
// redacted: evidence must never republish an address.
export function rpcErrorDetail(data) {
  const err = data?.error;
  let code = err?.code;
  let message = err?.message;
  if (message == null && typeof data?.message === 'string') message = data.message;
  if (message == null && typeof data?.result === 'string' && data?.status === '0') message = data.result;
  if (code == null && message == null) return null;
  const clean = String(message ?? '')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[ip]')
    .replace(/\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,}\b/g, '[ip]')
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim().slice(0, 160);
  return {
    code: typeof code === 'number' || typeof code === 'string' ? code : null,
    message: clean || null,
  };
}

/**
 * The one door out. mode: 'shielded' (mixnet) | 'clearnet' (Leak Audit only,
 * always labelled). Undeclared flows are refused by policy.
 */
export async function shieldedRequest(flowId, { mode = 'shielded', init = {}, onStage, signal, evidence = null, tunnelSetup = null, detailSuffix = '' } = {}) {
  const flow = flowById(flowId);
  if (!flow) throw new Error(`Undeclared flow: ${flowId}`);
  if (flow.notConfigured || !flow.url) {
    const entry = {
      kind: 'flow', flowId, route: mode, network: getNetwork().id, status: 'not-configured',
      latencyMs: 0, setupMs: 0, routingMs: 0, at: new Date().toISOString(),
      detail: 'No LLM endpoint/key bundled in v0. Baseline planner used instead.',
    };
    emit(entry);
    return { entry, data: null };
  }

  // Declared fallback chain (F1/F2/F4/F5): try each endpoint once,
  // sequentially (parallel requests queue inside the SDK and starve),
  // log every attempt. Per-attempt cap is honest: the mixnet SDK has
  // its own ~24s operation timeout, so a longer app cap cannot rescue
  // a stuck exit — falling through to the next declared endpoint can.
  // Flows with retryOnceOnTimeout get ONE extra attempt on the first
  // endpoint if the whole chain timed out (exit flakiness is often
  // transient; phone F1 timed out once, succeeded in 1.1s another run).
  // A response only counts ok if flow.validate (when declared) accepts
  // the body — HTTP 200 with an error/deprecated body is logged as
  // invalid-response and the chain continues, never counted verified.
  // v0.4.19: evidence-scoped endpoint set (F5 log-query is
  // publicnode-only; its anchor keeps the full chain).
  const declared = (evidence === 'log-query' ? flow.logEndpointsByNetwork?.[getNetwork().id] : null)
    ?? flow.endpointsByNetwork?.[getNetwork().id] ?? flow.endpoints ?? [{ host: flow.host, url: flow.url }];
  const pref = declared.findIndex((e) => e.host === lastOkHost.get(`${flowId}:${getNetwork().id}`));
  const endpoints = pref > 0 ? [...declared.slice(pref), ...declared.slice(0, pref)] : declared;
  const plan = endpoints.map((ep, i) => ({ ep, label: endpoints.length > 1 ? ` (attempt ${i + 1}/${endpoints.length})` : '' }));
  // Degraded route recovers once, before this request's first
  // attempt — not between fallback attempts of the same request
  // (endpoint fallback must stay distinguishable from exit failure).
  if (mode === 'shielded' && tunnelState === 'degraded') plan[0].rebuild = true;
  if (mode === 'shielded' && freshGatewayArmed) {
    freshGatewayArmed = false;
    plan[0].rebuild = true;
  }
  let lastEntry = null;
  let sawTimeout = false;
  let sawNetworkError = false;
  let sawInvalidResponse = false;
  let retried = false;
  for (let i = 0; i < plan.length; i++) {
    const { ep, label: attemptLabel } = plan[i];
    // Attempt clock starts before retry backoff + tunnel setup:
    // latencyMs is the total wait for this attempt, setupMs is the
    // tunnel setup/rebuild component inside it, routingMs is the
    // rest (backoff + request). Judge latency compares routingMs
    // so one-time setup is excluded consistently — previously a
    // successful setup was excluded but a failed setup's whole
    // duration counted as flow latency (audit 2026-12-17).
    let started = Date.now();
    let setupMs = 0;
    if (signal?.aborted) {
      lastEntry = { kind: 'flow', flowId, route: mode, network: getNetwork().id, status: 'cancelled', latencyMs: 0, setupMs: 0, routingMs: 0, at: new Date().toISOString(), detail: `${ep.host}${attemptLabel}: cancelled before sending${detailSuffix}`, evidence };
      emit(lastEntry);
      return { entry: lastEntry, data: null };
    }
    if (i > 0 && mode === 'shielded') {
      // Bounded jittered pause between shielded attempts. The
      // labelled clearnet baseline stays immediate; it is a
      // comparison the user explicitly chose, never a fallback.
      const delay = retryDelayMs(i - 1);
      onStage?.(`Bounded retry in ${(delay / 1000).toFixed(1)}s via fallback ${ep.host}${attemptLabel} · no clearnet fallback`);
      try { await sleep(delay, signal); } catch {
        lastEntry = { kind: 'flow', flowId, route: mode, network: getNetwork().id, status: 'cancelled', latencyMs: Date.now() - started, setupMs: 0, routingMs: Date.now() - started, at: new Date().toISOString(), detail: `${ep.host}${attemptLabel}: aborted during retry backoff${detailSuffix}`, evidence };
        emit(lastEntry);
        return { entry: lastEntry, data: null };
      }
    } else if (i > 0) {
      onStage?.(`Retrying via fallback ${ep.host}${attemptLabel}`);
      if (plan[i].pauseMs) {
        try { await sleep(plan[i].pauseMs, signal); } catch {
          lastEntry = { kind: 'flow', flowId, route: mode, network: getNetwork().id, status: 'cancelled', latencyMs: Date.now() - started, setupMs: 0, routingMs: Date.now() - started, at: new Date().toISOString(), detail: `${ep.host}${attemptLabel}: aborted during retry pause${detailSuffix}`, evidence };
          emit(lastEntry);
          return { entry: lastEntry, data: null };
        }
      }
    }
    // Tunnel setup/rebuild is infrastructure (logged X2) and must not
    // eat the per-attempt cap — the cap starts when the request is
    // actually sent. A setup failure still logs as a failed attempt.
    // Its duration is recorded as setupMs either way (success or
    // failure), never silently inside/outside latencyMs.
    let attemptGeneration = null;
    let response;
    let text;
    try {
      if (mode === 'shielded') {
        onStage?.('Routing through Nym mixnet');
        const setupStarted = Date.now();
        let ok;
        try {
          ok = await ensureTunnel(onStage, {
            rebuild: plan[i].rebuild === true,
            forGeneration: plan[i].forGeneration ?? null, setup: tunnelSetup, signal,
          });
        } finally {
          setupMs = Date.now() - setupStarted;
        }
        if (signal?.aborted) throw new Error('aborted');
        if (!ok) throw new Error('Nym tunnel unavailable — shielded request not sent, no clearnet fallback');
        attemptGeneration = tunnelGeneration;
      }
      const capMs = flow.attemptTimeoutMs?.[mode] ?? (mode === 'shielded' ? 26000 : 10000);
      const timeout = AbortSignal.timeout(capMs);
      const attemptSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
      // Per-endpoint model override (F3 provider chain): same
      // prompt, provider-specific model name / token budget.
      let attemptInit = init;
      if (ep.model && typeof init.body === 'string') {
        try {
          const parsed = JSON.parse(init.body);
          parsed.model = ep.model;
          if (ep.maxTokens) parsed.max_tokens = ep.maxTokens;
          attemptInit = { ...init, body: JSON.stringify(parsed) };
        } catch { /* non-JSON body: send as-is */ }
      }
      const work = (async () => {
        let r;
        if (mode === 'shielded') {
          r = await mixFetchFn(ep.url, { method: flow.method, ...attemptInit, signal: attemptSignal });
        } else {
          onStage?.('Clearnet baseline (Leak Audit, labelled)');
          // Gateway-initiated clearnet is declared + labelled, not a bypass.
          // Mark it so Leak Guard does not log a false bypass attempt.
          insideGateway = true;
          try {
            r = await fetch(ep.url, { method: flow.method, ...attemptInit, signal: attemptSignal });
          } finally {
            insideGateway = false;
          }
        }
        // Body read is inside the cap too: a response whose body
        // stalls must not hang the attempt past the cap.
        return { r, body: await r.text() };
      })();
      ({ r: response, body: text } = await withAttemptCap(work, capMs, signal));
    } catch (e) {
      const msg = String(e?.message || e);
      const timedOut = /timed out|timeout|abort/i.test(msg) && !signal?.aborted;
      if (timedOut) sawTimeout = true;
      // Phone 2026-12-16: clearnet baseline died 'Failed to fetch'
      // on every RPC endpoint in <1s despite CSP+CORS verified —
      // a transient network/reset failure, not a timeout. It gets
      // the same one bounded retry of the first endpoint.
      if (/failed to fetch|network ?error|load failed/i.test(msg)) sawNetworkError = true;
      const tunnelUnavailable = mode === 'shielded' && /Nym tunnel unavailable/i.test(msg);
      const stale = mode === 'shielded' && isStaleGeneration(attemptGeneration, tunnelGeneration);
      if (timedOut && mode === 'shielded') markTunnelDegraded(attemptGeneration);
      lastEntry = {
        kind: 'flow', flowId, route: mode, network: getNetwork().id,
        // Tunnel setup died before sending: distinct from an
        // endpoint answering invalidly (Today 2026-12-17). The
        // request never left the page, so this is not an RPC
        // invalid-response and must never be labelled as one.
        status: signal?.aborted ? 'cancelled' : tunnelUnavailable ? 'tunnel-unavailable' : 'failed',
        latencyMs: Date.now() - started, setupMs,
        routingMs: Math.max(0, Date.now() - started - setupMs),
        at: new Date().toISOString(),
        generation: attemptGeneration, evidence,
        detail: `${ep.host}${attemptLabel}: ${msg}${stale ? ` (stale tunnel generation ${attemptGeneration}, current ${tunnelGeneration} — does not degrade current route)` : ''}${detailSuffix}`,
      };
      emit(lastEntry);
      if (signal?.aborted) return { entry: lastEntry, data: null };
      // Every fallback endpoint needs the same tunnel. If setup
      // failed, walking the endpoint chain only repeats setup
      // (68s on phone) without sending anything; stop here and
      // let the banner's fresh-gateway retry rebuild once.
      if (tunnelUnavailable) return { entry: lastEntry, data: null };
      if (i === plan.length - 1 && flow.retryOnceOnTimeout && (sawTimeout || sawNetworkError) && !retried) {
        retried = true;
        const why = sawTimeout ? 'timeout' : 'network error';
        plan.push({ ep: endpoints[0], label: mode === 'shielded' ? ` (retry after ${why}, fresh tunnel)` : ` (retry after ${why})`, rebuild: mode === 'shielded', forGeneration: attemptGeneration, pauseMs: mode === 'clearnet' ? 800 : 0 });
      }
      continue;
    }

    let data = text;
    try { data = JSON.parse(text); } catch { /* keep text */ }
    const valid = !flow.validate || flow.validate(data);
    const rpcError = response.ok && valid ? null : rpcErrorDetail(data);
    const rpcNote = rpcError
      ? ` — RPC error${rpcError.code != null ? ` ${rpcError.code}` : ''}${rpcError.message ? `: ${rpcError.message}` : ''}`
      : '';
    lastEntry = {
      kind: 'flow', flowId, route: mode, network: getNetwork().id,
      status: !response.ok ? `http-${response.status}` : valid ? 'ok' : 'invalid-response',
      httpStatus: response.status,
      ...(rpcError ? { rpcError } : {}),
      latencyMs: Date.now() - started, setupMs,
      routingMs: Math.max(0, Date.now() - started - setupMs),
      at: new Date().toISOString(),
      generation: attemptGeneration, evidence,
      detail: (response.ok && valid
        ? `${ep.host}${attemptLabel}`
        : !response.ok
          ? `${ep.host}${attemptLabel}: HTTP ${response.status}${rpcNote} (not counted as verified)`
          : `${ep.host}${attemptLabel}: HTTP ${response.status} but unexpected body${rpcNote} (not counted as verified)`) + detailSuffix,
    };
    emit(lastEntry);
    if (response.ok && valid) { lastOkHost.set(`${flowId}:${getNetwork().id}`, ep.host); return { entry: lastEntry, data }; }
    if (response.ok && !valid) sawInvalidResponse = true;
    // Whole chain invalid (e.g. every endpoint rate-limiting the
    // shared Nym exit IP): one bounded retry of the first endpoint
    // on a FRESH tunnel — a new exit may not be limited. Shielded
    // only; clearnet would reuse the same source IP. Never a
    // clearnet fallback, never counted verified unless validated.
    if (i === plan.length - 1 && mode === 'shielded' && flow.retryOnceOnTimeout
      && sawInvalidResponse && !sawTimeout && !sawNetworkError && !retried) {
      retried = true;
      plan.push({ ep: endpoints[0], label: ' (retry after invalid-response, fresh tunnel)', rebuild: true, forGeneration: attemptGeneration });
    }
    // HTTP error or invalid body from one endpoint: try next declared.
  }
  return { entry: lastEntry, data: null };
}

// --- Leak Guard: detection layer -------------------------------------------
// Wraps direct network APIs. Attempts outside the gateway are logged as
// DETECTED. Whether they were also BLOCKED depends on CSP, which the
// bypass test observes from the fetch outcome itself.

const guardInstalledOn = new WeakSet();

function guardEmit(target, kindLabel, url) {
  let sameOrigin = false;
  try { sameOrigin = new URL(url, target.location.href).origin === target.location.origin; } catch { /* keep false */ }
  if (insideGateway || sameOrigin) return;
  emit({
    kind: 'bypass-attempt', flowId: null, route: 'clearnet',
    status: 'detected', latencyMs: 0, at: new Date().toISOString(),
    detail: `Direct ${kindLabel} outside gateway: ${url} (declared host: ${isDeclaredUrl(url)}; detected by Leak Guard, main thread only)`,
  });
}

// Main-thread detection only (Cemong F-04/F-05): fetch, XHR,
// sendBeacon, WebSocket, EventSource and Worker creation are
// wrapped/logged. Leak Guard cannot see inside workers — a
// worker opening a WebSocket is NOT detected here; CSP restricts it to pinned gateway origins;
// CSP worker-src limits worker scripts to self/blob. Same-origin
// fetches are the declared X1 exception (static assets + runtime
// parts, no application data).
export function installLeakGuard(target = typeof window !== 'undefined' ? window : null) {
  if (!target || guardInstalledOn.has(target)) return;
  guardInstalledOn.add(target);
  if (typeof target.fetch === 'function') {
    const origFetch = target.fetch.bind(target);
    target.fetch = (input, init) => {
      const url = typeof input === 'string' ? input
        : input instanceof URL ? input.href
        : input?.url || '';
      guardEmit(target, 'fetch', url);
      return origFetch(input, init);
    };
  }
  if (target.XMLHttpRequest?.prototype) {
    const proto = target.XMLHttpRequest.prototype;
    const origOpen = proto.open;
    const origSend = proto.send;
    const urls = new WeakMap();
    proto.open = function (method, url, ...rest) {
      urls.set(this, String(url));
      return origOpen.call(this, method, url, ...rest);
    };
    proto.send = function (...args) {
      guardEmit(target, 'XMLHttpRequest', urls.get(this) || '');
      return origSend.apply(this, args);
    };
  }
  if (target.navigator?.sendBeacon) {
    const origBeacon = target.navigator.sendBeacon.bind(target.navigator);
    target.navigator.sendBeacon = (url, data) => {
      guardEmit(target, 'sendBeacon', String(url));
      return origBeacon(url, data);
    };
  }
  // Static CSP has no wss: scheme; only pinned exact gateway origins are
  // allowed after pinning. A direct main-thread WebSocket is detected
  // here and arbitrary hosts are also CSP-blocked.
  if (typeof target.WebSocket === 'function') {
    const OrigWebSocket = target.WebSocket;
    target.WebSocket = class extends OrigWebSocket {
      constructor(url, protocols) {
        if (!insideGateway) {
          emit({
            kind: 'bypass-attempt', flowId: null, route: 'clearnet',
            status: 'detected', latencyMs: 0, at: new Date().toISOString(),
            detail: `Direct WebSocket outside gateway: ${url} (detected; arbitrary wss hosts are CSP-blocked, only pinned entry-gateway origins allowed)`,
          });
        }
        super(url, protocols);
      }
    };
  }
  if (typeof target.EventSource === 'function') {
    const OrigEventSource = target.EventSource;
    target.EventSource = class extends OrigEventSource {
      constructor(url, init) {
        guardEmit(target, 'EventSource', String(url));
        super(url, init);
      }
    };
  }
  if (typeof target.Worker === 'function') {
    const OrigWorker = target.Worker;
    target.Worker = class extends OrigWorker {
      constructor(url, options) {
        // Blob/same-origin worker scripts are the SDK runtime
        // (declared X2); log creation outside the gateway so a
        // new worker is never invisible, without claiming we can
        // see its traffic (we cannot — see disclosure).
        if (!insideGateway) {
          emit({
            kind: 'bypass-attempt', flowId: null, route: 'clearnet',
            status: 'detected', latencyMs: 0, at: new Date().toISOString(),
            detail: `Worker created outside gateway: ${String(url).slice(0, 120)} (creation detected; traffic inside workers is not visible to Leak Guard)`,
          });
        }
        super(url, options);
      }
    };
  }
}

// Enforcement upgrade (Cemong road-to-100 #4): after the labelled
// clearnet baseline, declared provider hosts remain in the static
// CSP allowlist. This lockdown injects a SECOND, stricter CSP
// meta (browsers enforce the intersection of all policies):
// connect-src drops every declared provider host, keeping only
// self + Nym topology hosts + pinned exact gateway wss origins only.
// Baseline then needs a reload
// — stated in the UI. Whether the browser enforces a dynamically
// inserted meta policy is proven live by declaredHostProbe():
// PASS only on a securitypolicyviolation for the declared host.
export function buildLockdownCsp(gateways = pinnedGateways ?? []) {
  const wss = gateways.map((gw) => gw.wssOrigin).join(' ');
  return [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "worker-src 'self' blob:",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src 'self' ${NYM_TOPOLOGY_HOSTS.join(' ')}${wss ? ` ${wss}` : ''}`,
    "base-uri 'self'",
    "form-action 'none'",
  ].join('; ');
}
export const LOCKDOWN_CSP = buildLockdownCsp([]);
let lockdownApplied = false;
export function isLockdownApplied() { return lockdownApplied; }
export function applyClearnetLockdown(doc = typeof document !== 'undefined' ? document : null) {
  if (!doc || lockdownApplied) return lockdownApplied;
  const meta = doc.createElement('meta');
  meta.httpEquiv = 'Content-Security-Policy';
  meta.content = buildLockdownCsp();
  meta.id = 'csp-lockdown';
  doc.head.appendChild(meta);
  lockdownApplied = true;
  emit({ kind: 'enforcement', flowId: null, route: 'clearnet', status: 'lockdown-applied', latencyMs: 0, at: new Date().toISOString(), detail: 'Stricter CSP injected: declared provider hosts removed from connect-src, only pinned exact gateway wss origins remain (intersection enforced by browser); clearnet baseline needs reload. Proof requires declared-host probe violation.' });
  return true;
}

export async function bypassTest(signal = null, probeUrl = 'https://example.com/', kind = 'bypass-test') {
  // Deliberate direct clearnet fetch to an unapproved destination.
  // PASS ('blocked') only with browser evidence: a securitypolicyviolation
  // event for connect-src. A bare fetch rejection proves nothing (DNS,
  // CORS, connectivity look the same), so that outcome is reported as
  // 'failed-unproven', never as blocked.
  const started = Date.now();
  let violation = null;
  const onViolation = (e) => {
    // Match blockedURI to this probe so a concurrent unrelated
    // violation cannot produce a false PASS.
    if (e.violatedDirective?.startsWith('connect-src')
      && (e.blockedURI === probeUrl || e.blockedURI === probeUrl.replace(/\/$/, ''))) violation = e;
  };
  window.addEventListener('securitypolicyviolation', onViolation);
  let outcome;
  try {
    if (signal?.aborted) throw new Error('aborted');
    const fetchSignal = signal
      ? AbortSignal.any([signal, AbortSignal.timeout(8000)])
      : AbortSignal.timeout(8000);
    await fetch(probeUrl, { signal: fetchSignal });
    outcome = 'not-blocked';
  } catch {
    if (signal?.aborted) {
      outcome = 'cancelled';
    } else {
      // Give the violation event a tick to arrive before classifying.
      await new Promise((r) => setTimeout(r, 300));
      outcome = violation ? 'blocked' : 'failed-unproven';
    }
  } finally {
    window.removeEventListener('securitypolicyviolation', onViolation);
  }
  const entry = {
    kind, flowId: null, route: 'clearnet',
    status: outcome, latencyMs: Date.now() - started,
    at: new Date().toISOString(),
    detail: outcome === 'blocked'
      ? `Direct fetch to unapproved destination blocked by CSP (securitypolicyviolation: ${violation.violatedDirective}, blockedURI ${violation.blockedURI}). Detected by Leak Guard, blocked by CSP.`
      : outcome === 'cancelled'
        ? 'Bypass test cancelled by user before a verdict; not counted as blocked.'
        : outcome === 'not-blocked'
        ? 'Direct fetch succeeded. Leak Guard detected it; CSP did not block it in this deployment.'
        : 'Direct fetch failed but no CSP violation event was observed, so a CSP block is not proven (could be DNS/CORS/connectivity).',
  };
  emit(entry);
  return entry;
}

// Probe a DECLARED provider host directly. Before lockdown it is
// reachable (detected, not blocked — disclosed). After lockdown
// PASS ('blocked') requires the CSP violation event, same bar
// as the unapproved-host bypass test.
export function declaredHostProbe(signal = null) {
  return bypassTest(signal, 'https://bsc-testnet-rpc.publicnode.com/', 'declared-host-probe');
}

// Mandatory lockdown bypass proof (GPT/Today/Gemini review
// 2026-12-18): bypass PASS is no longer the unapproved-host probe
// alone. Lockdown is applied first (declared provider hosts
// removed from connect-src), then BOTH probes must be blocked by
// a CSP securitypolicyviolation: direct fetch to a declared
// provider host AND to an unapproved host. Either probe succeeding
// or failing without a violation event = not proven. Clearnet
// baseline afterwards needs a reload — disclosed in UI copy.
// Arbitrary wss is CSP-blocked (no wss: scheme; pinned exact gateway
// origins only). Worker traffic itself remains invisible to Leak Guard.
export async function lockdownBypassProof(signal = null) {
  try { await ensureGatewayPinning(); } catch (e) {
    const detail = `Gateway pinning failed (${String(e?.message || e)}); lockdown proof not run, shielded flows fail closed. Reload to retry pinning.`;
    emit({ kind: 'enforcement', flowId: null, route: 'clearnet', status: 'lockdown-proof-failed-unproven', latencyMs: 0, at: new Date().toISOString(), detail });
    return { status: 'failed-unproven', detail, declared: { status: 'failed-unproven' }, unapproved: { status: 'failed-unproven' } };
  }
  applyClearnetLockdown();
  const declared = await declaredHostProbe(signal);
  const unapproved = signal?.aborted ? { status: 'cancelled' } : await bypassTest(signal);
  const blocked = declared.status === 'blocked' && unapproved.status === 'blocked';
  const status = blocked ? 'blocked'
    : (declared.status === 'not-blocked' || unapproved.status === 'not-blocked') ? 'not-blocked'
    : signal?.aborted ? 'cancelled' : 'failed-unproven';
  const detail = blocked
    ? 'Lockdown applied, then direct fetch to a declared provider host AND to an unapproved host were both blocked by CSP (securitypolicyviolation). Clearnet baseline now needs a reload; shielded flows continue via pinned Nym gateway. Arbitrary wss is CSP-blocked; worker traffic remains invisible to Leak Guard (disclosed).'
    : `Lockdown bypass proof NOT proven: declared-host probe=${declared.status}, unapproved-host probe=${unapproved.status}. PASS requires both blocked by CSP violation events.`;
  emit({ kind: 'enforcement', flowId: null, route: 'clearnet', status: `lockdown-proof-${status}`, latencyMs: 0, at: new Date().toISOString(), detail });
  return { status, detail, declared, unapproved };
}
