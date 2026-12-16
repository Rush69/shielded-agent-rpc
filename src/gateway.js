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

import { flowById, isDeclaredUrl } from './flows.js';

let mixFetchFn = null;
let insideGateway = false; // gateway-initiated fetches are declared, not bypass
let tunnelState = 'idle'; // idle | connecting | ready | failed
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
  failed: 'Nym connection failed · request not shielded. Retry or choose clearnet',
};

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

export async function ensureTunnel(onStage) {
  if (tunnelState === 'ready') return true;
  if (tunnelState === 'connecting') return false;
  setTunnelState('connecting');
  const started = Date.now();
  try {
    // Lazy-load: the ~18 MB shielded runtime (WASM worker) is downloaded
    // only when a shielded request is actually sent, never on page load.
    // Stages are real boundaries: dynamic import = download + module init;
    // setupMixTunnel = worker init + topology + gateway connect (the SDK
    // exposes no finer callbacks, so we do not invent sub-stages).
    onStage?.('Downloading shielded runtime · ~18 MB (first shielded request only)');
    // Runtime part fetches + SDK bootstrap are gateway-initiated declared
    // infrastructure (X1/X2), not bypass attempts.
    insideGateway = true;
    let mod;
    try {
      mod = await import('@nymproject/mix-fetch');
      onStage?.('Initializing and connecting to Nym · shielded request not sent yet');
      // forceTls: entry gateway is always wss:// (never plain ws://), which
      // is what the CSP wss: scheme allowance is scoped to.
      await mod.setupMixTunnel({ forceTls: true });
    } finally {
      insideGateway = false;
    }
    mixFetchFn = mod.mixFetch;
    setTunnelState('ready');
    emit({
      kind: 'tunnel',
      flowId: 'X2',
      route: 'infrastructure',
      status: 'ready',
      latencyMs: Date.now() - started,
      at: new Date().toISOString(),
      detail: 'Tunnel setup (declared infrastructure exception)',
    });
    return true;
  } catch (e) {
    setTunnelState('failed');
    emit({
      kind: 'tunnel',
      flowId: 'X2',
      route: 'infrastructure',
      status: 'failed',
      latencyMs: Date.now() - started,
      at: new Date().toISOString(),
      detail: String(e?.message || e),
    });
    return false;
  }
}

/**
 * The one door out. mode: 'shielded' (mixnet) | 'clearnet' (Leak Audit only,
 * always labelled). Undeclared flows are refused by policy.
 */
export async function shieldedRequest(flowId, { mode = 'shielded', init = {}, onStage, signal } = {}) {
  const flow = flowById(flowId);
  if (!flow) throw new Error(`Undeclared flow: ${flowId}`);
  if (flow.notConfigured || !flow.url) {
    const entry = {
      kind: 'flow', flowId, route: mode, status: 'not-configured',
      latencyMs: 0, at: new Date().toISOString(),
      detail: 'No LLM endpoint/key bundled in v0. Baseline planner used instead.',
    };
    emit(entry);
    return { entry, data: null };
  }

  // Declared fallback chain (F4): try each endpoint once, log every
  // attempt. Per-attempt cap is honest: the mixnet SDK has its own
  // ~24s operation timeout, so a longer app cap cannot rescue a stuck
  // exit — falling through to the next declared endpoint can.
  const endpoints = flow.endpoints ?? [{ host: flow.host, url: flow.url }];
  let lastEntry = null;
  for (let i = 0; i < endpoints.length; i++) {
    const ep = endpoints[i];
    const attemptLabel = endpoints.length > 1 ? ` (attempt ${i + 1}/${endpoints.length})` : '';
    if (i > 0) onStage?.(`Retrying via fallback ${ep.host}${attemptLabel}`);
    const started = Date.now();
    const capMs = flow.attemptTimeoutMs?.[mode] ?? (mode === 'shielded' ? 45000 : 10000);
    const timeout = AbortSignal.timeout(capMs);
    const attemptSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let response;
    try {
      if (mode === 'shielded') {
        onStage?.('Routing through Nym mixnet');
        const ok = await ensureTunnel(onStage);
        if (!ok) throw new Error('Nym tunnel unavailable');
        response = await mixFetchFn(ep.url, { method: flow.method, ...init, signal: attemptSignal });
      } else {
        onStage?.('Clearnet baseline (Leak Audit, labelled)');
        // Gateway-initiated clearnet is declared + labelled, not a bypass.
        // Mark it so Leak Guard does not log a false bypass attempt.
        insideGateway = true;
        try {
          response = await fetch(ep.url, { method: flow.method, ...init, signal: attemptSignal });
        } finally {
          insideGateway = false;
        }
      }
    } catch (e) {
      lastEntry = {
        kind: 'flow', flowId, route: mode,
        status: signal?.aborted ? 'cancelled' : 'failed',
        latencyMs: Date.now() - started, at: new Date().toISOString(),
        detail: `${ep.host}${attemptLabel}: ${String(e?.message || e)}`,
      };
      emit(lastEntry);
      if (signal?.aborted) return { entry: lastEntry, data: null };
      continue;
    }

    const text = await response.text();
    let data = text;
    try { data = JSON.parse(text); } catch { /* keep text */ }
    lastEntry = {
      kind: 'flow', flowId, route: mode,
      status: response.ok ? 'ok' : `http-${response.status}`,
      httpStatus: response.status,
      latencyMs: Date.now() - started, at: new Date().toISOString(),
      detail: `${ep.host}${attemptLabel}`,
    };
    emit(lastEntry);
    if (response.ok) return { entry: lastEntry, data };
    // HTTP error from one echo endpoint (e.g. CDN challenge): try next.
  }
  return { entry: lastEntry, data: null };
}

// --- Leak Guard: detection layer -------------------------------------------
// Wraps direct network APIs. Attempts outside the gateway are logged as
// DETECTED. Whether they were also BLOCKED depends on CSP, which the
// bypass test observes from the fetch outcome itself.

let guardInstalled = false;

export function installLeakGuard() {
  if (guardInstalled || typeof window === 'undefined') return;
  guardInstalled = true;
  const origFetch = window.fetch.bind(window);
  window.fetch = (input, init) => {
    const url = typeof input === 'string' ? input
      : input instanceof URL ? input.href
      : input?.url || '';
    // Same-origin fetches are the declared X1 exception (static assets +
    // shielded runtime parts). They carry no application data.
    let sameOrigin = false;
    try { sameOrigin = new URL(url, window.location.href).origin === window.location.origin; } catch { /* keep false */ }
    if (!insideGateway && !sameOrigin) {
      emit({
        kind: 'bypass-attempt', flowId: null, route: 'clearnet',
        status: 'detected', latencyMs: 0, at: new Date().toISOString(),
        detail: `Direct fetch outside gateway: ${url} (declared host: ${isDeclaredUrl(url)})`,
      });
    }
    return origFetch(input, init);
  };
  // CSP must allow wss: as a scheme (decentralized entry gateways), so a
  // direct main-thread WebSocket is detected here even though CSP cannot
  // block it. The SDK tunnel runs in a worker and is not affected.
  const OrigWebSocket = window.WebSocket;
  window.WebSocket = class extends OrigWebSocket {
    constructor(url, protocols) {
      if (!insideGateway) {
        emit({
          kind: 'bypass-attempt', flowId: null, route: 'clearnet',
          status: 'detected', latencyMs: 0, at: new Date().toISOString(),
          detail: `Direct WebSocket outside gateway: ${url} (detected; CSP allows wss: for entry gateways, so not blocked by CSP)`,
        });
      }
      super(url, protocols);
    }
  };
}

export async function bypassTest() {
  // Deliberate direct clearnet fetch to an unapproved destination.
  // PASS ('blocked') only with browser evidence: a securitypolicyviolation
  // event for connect-src. A bare fetch rejection proves nothing (DNS,
  // CORS, connectivity look the same), so that outcome is reported as
  // 'failed-unproven', never as blocked.
  const started = Date.now();
  let violation = null;
  const onViolation = (e) => {
    if (e.violatedDirective?.startsWith('connect-src')) violation = e;
  };
  window.addEventListener('securitypolicyviolation', onViolation);
  let outcome;
  try {
    await fetch('https://example.com/', { signal: AbortSignal.timeout(8000) });
    outcome = 'not-blocked';
  } catch {
    // Give the violation event a tick to arrive before classifying.
    await new Promise((r) => setTimeout(r, 300));
    outcome = violation ? 'blocked' : 'failed-unproven';
  } finally {
    window.removeEventListener('securitypolicyviolation', onViolation);
  }
  const entry = {
    kind: 'bypass-test', flowId: null, route: 'clearnet',
    status: outcome, latencyMs: Date.now() - started,
    at: new Date().toISOString(),
    detail: outcome === 'blocked'
      ? `Direct fetch to unapproved destination blocked by CSP (securitypolicyviolation: ${violation.violatedDirective}, blockedURI ${violation.blockedURI}). Detected by Leak Guard, blocked by CSP.`
      : outcome === 'not-blocked'
        ? 'Direct fetch succeeded. Leak Guard detected it; CSP did not block it in this deployment.'
        : 'Direct fetch failed but no CSP violation event was observed, so a CSP block is not proven (could be DNS/CORS/connectivity).',
  };
  emit(entry);
  return entry;
}
