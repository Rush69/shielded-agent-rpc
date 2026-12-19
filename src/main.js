import { TASKS, runFlow, summarize } from './agent.js';
import { FLOWS, getNetwork, setNetwork } from './flows.js';
import { recordDeviceRun } from './reliability.js';
import { installLeakGuard, bypassTest, declaredHostProbe, applyClearnetLockdown, lockdownBypassProof, ensureGatewayPinning, onLog, getLog, getTunnelState, onTunnelState, TUNNEL_COPY, armFreshGateway } from './gateway.js';
import { buildReport, downloadReport, proofFromLog, flowStatusFromLog, isFailureStatus } from './report.js';
import { RECORDED_EVIDENCE } from './recorded.js';
import { judgeChecklist, entriesLatencyMs } from './judge.js';
import {
  waitCheckpoint, REASSURANCE_COPY, DECISION_COPY, RETRY_LABEL,
  cancelCopy, cancelledVerdict, failureVerdict,
} from './wait-ux.js';

installLeakGuard();
// Pin exact entry-gateway wss origins at page load (narrows static wss:
// scheme via CSP intersection). Failure is logged by the first shielded
// request failing closed; never a silent arbitrary-wss fallback claim.
ensureGatewayPinning().catch(() => {});

// v0.4.10: header is static (not sticky, no collapse, no scroll
// listener). The collapsing sticky header kept ghosting/overlapping
// on Rico's phone (videos 10:15, 10:20) despite opaque fixes, so the
// topbar now simply scrolls away with the page.

const $ = (id) => document.getElementById(id);
let mode = 'shielded';
let abort = null;
let waitTimer = null;
let decisionAck = false;
// Runtime-cached honesty for cancel copy: true once a tunnel has
// connected (runtime downloaded) in this or a previous session.
let runtimeCached = false;
try { runtimeCached = localStorage.getItem('shielded-runtime-cached') === '1'; } catch { /* private mode */ }
function markRuntimeCached() {
  runtimeCached = true;
  try { localStorage.setItem('shielded-runtime-cached', '1'); } catch { /* ignore */ }
  for (const id of ['wait-cancel-note', 'leak-wait-cancel-note']) {
    const note = $(id);
    if (note) note.textContent = cancelCopy(true);
  }
}

// Tabs (hash deep-linkable: #console #leak #report #threat)
function activateTab(name) {
  document.querySelectorAll('.tabbar button').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === name);
    if (b.dataset.tab === name) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.id === `tab-${name}`));
  if (name === 'report') renderReport();
  window.scrollTo({ top: 0 });
}
document.querySelectorAll('.tabbar button').forEach((btn) => {
  btn.addEventListener('click', () => {
    activateTab(btn.dataset.tab);
    history.replaceState(null, '', `#${btn.dataset.tab}`);
  });
});
// Initial hash activation happens at the bottom of this file, after
// renderReport and its helpers are defined.

// Mode toggle
function setMode(next) {
  mode = next;
  $('mode-shielded').classList.toggle('active', mode === 'shielded');
  $('mode-clearnet').classList.toggle('active', mode === 'clearnet');
  $('mode-clearnet').classList.toggle('clearnet', mode === 'clearnet');
  $('mode-shielded').setAttribute('aria-pressed', String(mode === 'shielded'));
  $('mode-clearnet').setAttribute('aria-pressed', String(mode === 'clearnet'));
}
$('mode-shielded').addEventListener('click', () => setMode('shielded'));
$('mode-clearnet').addEventListener('click', () => setMode('clearnet'));

// Network toggle: testnet default, mainnet READ-ONLY (no signing/funds).
function renderNetwork() {
  const n = getNetwork();
  $('net-testnet').classList.toggle('active', n.id === 'testnet');
  $('net-mainnet').classList.toggle('active', n.id === 'mainnet');
  $('net-testnet').setAttribute('aria-pressed', String(n.id === 'testnet'));
  $('net-mainnet').setAttribute('aria-pressed', String(n.id === 'mainnet'));
  $('network-badge').textContent = n.id === 'mainnet' ? 'BSC mainnet read-only · 56' : 'BSC testnet · 97';
  $('network-note').textContent = n.id === 'mainnet'
    ? 'BSC mainnet read-only: block/balance/eth_call/eth_getLogs only. No wallet, no signing, no funds. F5 range 5 blocks (rate limits).'
    : 'Default: BSC testnet (97). Mainnet is read-only evidence.';
  const judgeBtn = $('judge-demo');
  if (judgeBtn && !judgeBtn.disabled) {
    judgeBtn.textContent = n.id === 'mainnet'
      ? '▶ Judge demo — run full proof (BSC mainnet read-only)'
      : '▶ Judge demo — run full proof (BSC testnet)';
  }
}
$('net-testnet').addEventListener('click', () => { setNetwork('testnet'); renderNetwork(); renderProof(); renderReport(); });
$('net-mainnet').addEventListener('click', () => { setNetwork('mainnet'); renderNetwork(); renderProof(); renderReport(); });

// Tunnel pill + flow log
function renderTunnel() {
  const state = getTunnelState();
  const pill = $('tunnel-pill');
  pill.textContent = TUNNEL_COPY[state] || TUNNEL_COPY.idle;
  pill.className = `pill pill-${state}`;
}
onTunnelState(renderTunnel);

// Flow log: latest 5 by default, View all expands. Failures also surface
// in a banner above Proof — an F4 timeout mid-retry must not be buried.
let logExpanded = false;
let lastLog = [];
let bannerFlow = null;
const escapeHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
));
const plainLabel = (id) => {
  const f = FLOWS.find((x) => x.id === id);
  return f ? `${f.plain} (${f.id})` : (id || '');
};
// Plain tunnel stages for first read; technical detail stays in log.
function plainStage(text) {
  const t = String(text || '');
  if (/Downloading shielded runtime/.test(t)) return 'Step 1 of 3 · Downloading the privacy runtime (first run only, ~18 MB)…';
  if (/Initializing and connecting|Recovering Nym/.test(t)) return 'Step 2 of 3 · Connecting to the Nym privacy network — your request has not been sent yet.';
  if (/Retrying Nym tunnel setup/.test(t)) return 'Connection hiccup — retrying automatically. Your request has not been sent yet.';
  if (/Routing through Nym/.test(t)) return 'Step 3 of 3 · Sending through Nym — providers see a Nym exit, not you.';
  if (/Bounded retry|Retrying via fallback/.test(t)) return 'That endpoint did not answer — trying the next declared one, still through Nym. No direct fallback.';
  if (/Clearnet baseline/.test(t)) return 'Baseline step · Sending WITHOUT Nym, on purpose and labelled, so you can compare.';
  return t;
}
function renderLog() {
  const entries = [...lastLog].reverse();
  const shown = logExpanded ? entries : entries.slice(0, 5);
  $('flow-log').innerHTML = shown.length ? shown.map((e) => {
    const cls = e.status === 'ok' || e.status === 'ready' || e.status === 'blocked' ? 'ok'
      : isFailureStatus(e.status) || e.status === 'not-blocked' ? 'bad' : '';
    const label = e.flowId ? plainLabel(e.flowId) : (e.kind === 'infrastructure' ? 'Nym connection' : e.kind);
    return `<li><span class="${cls}">${escapeHtml(label)} · ${escapeHtml(e.route)} · ${escapeHtml(e.status)}</span> · ${(e.latencyMs / 1000).toFixed(1)}s · ${escapeHtml(e.detail || '')}</li>`;
  }).join('') : '<li class="empty">No flows yet. Nothing has left this page.</li>';
  const toggle = $('log-toggle');
  toggle.classList.toggle('hidden', entries.length <= 5);
  toggle.textContent = logExpanded ? 'Show latest 5' : `View all (${entries.length})`;
}
$('log-toggle').addEventListener('click', () => { logExpanded = !logExpanded; renderLog(); });

function renderFailure(entry) {
  const banner = $('failure-banner');
  // http-*/invalid-response are failures too: a flow failing on
  // every endpoint with HTTP errors previously showed no banner
  // (audit 2026-12-17). Intermediate fallback failures clear when
  // a later attempt of the same flow succeeds (below).
  if (isFailureStatus(entry.status)) {
    bannerFlow = entry.flowId;
    const attempt = /\(attempt (\d+)\/(\d+)\)/.exec(entry.detail || '');
    const retryNote = entry.status === 'tunnel-unavailable'
      ? 'Request was not sent, so endpoint fallback cannot help — every endpoint needs the same tunnel. Retry shielded rebuilds on a fresh gateway; no clearnet fallback.'
      : attempt && Number(attempt[1]) < Number(attempt[2])
      ? `Fallback retry ${Number(attempt[1]) + 1}/${attempt[2]} runs automatically — watch the stage above.`
      : attempt
        ? 'All declared fallback endpoints failed this run. No clearnet fallback was used. Retry the shielded request — recovery is single-flight and bounded.'
        : 'See the flow log and Routing Report for the full evidence.';
    banner.innerHTML = `<strong>⚠ ${escapeHtml(entry.flowId ? plainLabel(entry.flowId) : 'Nym connection')} ${entry.status === 'tunnel-unavailable' ? 'not verified — Nym tunnel unavailable' : `failed${entry.status !== 'failed' ? ` (${escapeHtml(entry.status)})` : ''}`}</strong>
      · ${(entry.latencyMs / 1000).toFixed(1)}s<br>
      ${escapeHtml(failureVerdict(entry))}<br>
      <span class="mono">${escapeHtml(entry.detail || '')}</span><br>${retryNote}
      <div class="row banner-actions">
        <button id="banner-retry" class="btn btn-primary">${RETRY_LABEL}</button>
        <button id="banner-recorded" class="btn">See recorded evidence</button>
      </div>`;
    // Guard: banner can appear mid-run (fallback attempt failed);
    // arming fresh-gateway then would rebuild mid-run, and clicking
    // a disabled primary-send is a no-op (audit 2026-12-17).
    $('banner-retry').addEventListener('click', () => {
      if (abort || $('primary-send').disabled) return;
      armFreshGateway(); $('primary-send').click();
    });
    $('banner-recorded').addEventListener('click', () => document.querySelector('[data-tab="report"]').click());
    banner.classList.remove('hidden');
  } else if ((entry.status === 'ok' && entry.flowId
      && (entry.flowId === bannerFlow || bannerFlow === 'X2'))
    || (entry.kind === 'tunnel' && entry.status === 'ready' && bannerFlow === 'X2')) {
    // A tunnel-failure banner (X2) must clear once the route
    // recovers and a flow succeeds — it previously stuck forever.
    bannerFlow = null;
    banner.classList.add('hidden');
    banner.innerHTML = '';
  }
}
// Proof derives from the same gateway log as the Flow log and Routing
// Report (shared state). Any run — Console task, Leak Audit, full
// report — updates Proof immediately; it can never say "No proof yet"
// above successful flows.
function renderProof() {
  const proof = proofFromLog(getLog());
  const hasTaskResult = !$('task-result').classList.contains('hidden');
  $('proof-empty').classList.toggle('hidden', proof.hasProof || hasTaskResult);
  const summary = $('proof-summary');
  summary.classList.toggle('hidden', !proof.hasProof);
  const badge = $('verified-badge');
  if (badge) {
    const n0 = proof.verifiedShieldedFlows;
    badge.textContent = `${n0 ? '✓ ' : ''}${n0}/${FLOWS.length} flows verified live this session`;
    badge.classList.toggle('pill-badge-ok', n0 > 0);
    // Report headline/counts/pending are NOT pushed piecemeal here:
    // applyReportSummary() re-derives all of them from the same proof
    // on every log entry (see onLog), so no stale mix can show.
  }
  if (proof.hasProof) {
    const n = proof.verifiedShieldedFlows;
    const verdict = n > 0
      ? `✓ Verified live: ${proof.verifiedFlowIds.map(plainLabel).join(', ')} went through Nym this session.`
      : '✗ Nothing verified yet this session — failures below are shown, not hidden.';
    summary.innerHTML = `
      <p class="proof-head">${escapeHtml(verdict)}</p>
      <p class="meta">Flow count: ${n} of ${FLOWS.length} declared flows (F1–F5) verified live this session — a flow counts only while its latest shielded attempt succeeded, so a later failure returns it to pending, matching the Judge checklist. The Judge demo checklist is still a different count — its 5 items are IP diff (F4) + F1/F2/F5 + CSP bypass (no F3) — so the two x/5 numbers can differ. Recorded past runs are separate, in the Report tab.</p>
      <ul class="proof-latest">${proof.latest.map((e) => `
        <li><span class="${e.status === 'ok' ? 'ok' : isFailureStatus(e.status) ? 'bad' : ''}">${escapeHtml(plainLabel(e.flowId))} · ${escapeHtml(e.route)} · ${escapeHtml(e.status)}</span>
        · ${(e.latencyMs / 1000).toFixed(1)}s · ${escapeHtml(e.detail || '')}</li>`).join('')}
      </ul>
      <p class="meta">Same evidence as the Flow log and Routing Report. Verified = the latest shielded evidence attempt succeeded this session (an earlier success or clearnet success never keeps a flow verified after a failure); it does not prove every possible request is leak-free.</p>`;
  }
  $('proof-card').classList.toggle('has-failure', proof.latestFailed);
  $('proof-card').classList.toggle('has-result', proof.anyOk && !proof.latestFailed);
}

onLog((entry, log) => {
  if (entry.kind === 'tunnel' && entry.status === 'ready') markRuntimeCached();
  renderTunnel();
  lastLog = log;
  renderLog();
  renderFailure(entry);
  renderProof();
  renderReportSummary();
});

// Legible wait state: stage + elapsed + cancel, no fake progress bar.
// Gemini checkpoints: reassurance at 12s, decision at 25s (keep
// waiting vs recorded proof while the live run continues).
function startWait(title, flowIds) {
  const cancelBtn = $('wait-cancel');
  cancelBtn.disabled = false;
  cancelBtn.textContent = 'Cancel';
  $('wait-state').classList.remove('hidden');
  $('wait-title').textContent = title;
  $('wait-reassure').classList.add('hidden');
  $('wait-decision').classList.add('hidden');
  $('wait-decision-copy').textContent = DECISION_COPY;
  $('wait-cancel-note').textContent = cancelCopy(runtimeCached);
  decisionAck = false;
  $('wait-flows').innerHTML = flowIds.map((id) => {
    const f = FLOWS.find((x) => x.id === id);
    const label = id === 'BYPASS' ? 'Lockdown bypass proof (declared + unapproved hosts denied) — final step' : (f ? f.plain : id);
    return `<li id="wait-${id}">◌ ${label} <span class="ms">(${id})</span></li>`;
  }).join('');
  const started = Date.now();
  clearInterval(waitTimer);
  waitTimer = setInterval(() => {
    const elapsed = Date.now() - started;
    $('wait-elapsed').textContent = `${(elapsed / 1000).toFixed(1)}s`;
    const checkpoint = waitCheckpoint(elapsed);
    if (checkpoint !== 'none' && !decisionAck) {
      const reassure = $('wait-reassure');
      reassure.textContent = REASSURANCE_COPY;
      reassure.classList.remove('hidden');
    }
    if (checkpoint === 'decision' && !decisionAck) {
      $('wait-decision').classList.remove('hidden');
    }
  }, 100);
  abort = new AbortController();
  return abort.signal;
}
function stage(text) {
  const plain = plainStage(text);
  $('wait-stage').textContent = plain;
  // Past the download stage means the runtime is on this device.
  if (/^Step [23] of 3/.test(plain)) markRuntimeCached();
}
$('wait-keep').addEventListener('click', () => {
  decisionAck = true;
  $('wait-decision').classList.add('hidden');
  const reassure = $('wait-reassure');
  reassure.textContent = 'Keeping waiting for the live proof. '
    + 'If the Nym network stays thin, the failure will be shown '
    + 'honestly — nothing is sent directly as a fallback.';
  reassure.classList.remove('hidden');
});
$('wait-recorded').addEventListener('click', () => {
  // Recorded proof while the live run continues: switch tabs WITHOUT
  // cancelling. The wait card keeps its state on Console.
  decisionAck = true;
  $('wait-decision').classList.add('hidden');
  const reassure = $('wait-reassure');
  reassure.textContent = 'Live run continues in the background — '
    + 'come back to Console for its verdict. Recorded proof is '
    + 'labelled, not live.';
  reassure.classList.remove('hidden');
  activateTab('report');
  history.replaceState(null, '', '#report');
  const rec = $('recorded-details');
  if (rec) rec.open = true;
  $('recorded-evidence').scrollIntoView({ behavior: 'smooth', block: 'start' });
});
function flowDone(id, entries) {
  const li = $(`wait-${id}`);
  if (!li) return;
  const ok = entries.some((e) => e.status === 'ok');
  const ms = entries.reduce((a, e) => a + e.latencyMs, 0);
  li.classList.add('done');
  li.classList.toggle('failed', !ok);
  li.innerHTML = `${ok ? '✓' : '✗'} ${plainLabel(id)} <span class="ms">${(ms / 1000).toFixed(1)}s${ok ? '' : ' · failed, see banner below'}</span>`;
}

// One request at a time: disable competing actions while a run is active.
function setBusy(busy) {
  for (const id of ['primary-send', 'judge-demo', 'leak-run', 'report-run', 'bypass-run', 'lockdown-run', 'net-testnet', 'net-mainnet', 'mode-shielded', 'mode-clearnet']) {
    const el = $(id);
    if (el) el.disabled = busy;
  }
  document.querySelectorAll('#task-buttons .btn').forEach((b) => { b.disabled = busy; });
}
function endWait() {
  clearInterval(waitTimer);
  const cancelBtn = $('wait-cancel');
  cancelBtn.disabled = false;
  cancelBtn.textContent = 'Cancel';
  $('wait-state').classList.add('hidden');
  $('wait-reassure').classList.add('hidden');
  $('wait-decision').classList.add('hidden');
  abort = null;
}
function requestCancel(cancelBtn, stageEl) {
  if (!abort || abort.signal.aborted) return;
  // Immediate visible feedback: the tap registered and the wait
  // stops now, even if tunnel setup continues in the background.
  cancelBtn.disabled = true;
  cancelBtn.textContent = 'Cancelling…';
  stageEl.textContent = 'Cancelling — stopping the wait now. Nothing will be sent directly as a fallback.';
  abort.abort();
}
$('wait-cancel').addEventListener('click', () => requestCancel($('wait-cancel'), $('wait-stage')));

// Leak Audit wait card: same stage/elapsed/reassurance/decision/
// cancel contract as Console runs (audit 2026-12-17 — Leak Audit
// previously ran with no abort signal, so a thin-Nym shielded echo
// could not be stopped). Shares the single abort/waitTimer: only
// one run is ever active (setBusy), so banner/recorded guards that
// check `abort` now cover Leak Audit too.
function startLeakWait() {
  const cancelBtn = $('leak-wait-cancel');
  cancelBtn.disabled = false;
  cancelBtn.textContent = 'Cancel';
  $('leak-wait').classList.remove('hidden');
  $('leak-wait-reassure').classList.add('hidden');
  $('leak-wait-decision').classList.add('hidden');
  $('leak-wait-decision-copy').textContent = DECISION_COPY;
  $('leak-wait-cancel-note').textContent = cancelCopy(runtimeCached);
  decisionAck = false;
  const started = Date.now();
  clearInterval(waitTimer);
  waitTimer = setInterval(() => {
    const elapsed = Date.now() - started;
    $('leak-wait-elapsed').textContent = `${(elapsed / 1000).toFixed(1)}s`;
    const checkpoint = waitCheckpoint(elapsed);
    if (checkpoint !== 'none' && !decisionAck) {
      const reassure = $('leak-wait-reassure');
      reassure.textContent = REASSURANCE_COPY;
      reassure.classList.remove('hidden');
    }
    if (checkpoint === 'decision' && !decisionAck) {
      $('leak-wait-decision').classList.remove('hidden');
    }
  }, 100);
  abort = new AbortController();
  return abort.signal;
}
function leakStage(text) {
  const plain = plainStage(text);
  $('leak-wait-stage').textContent = plain;
  if (/^Step [23] of 3/.test(plain)) markRuntimeCached();
}
function endLeakWait() {
  clearInterval(waitTimer);
  const cancelBtn = $('leak-wait-cancel');
  cancelBtn.disabled = false;
  cancelBtn.textContent = 'Cancel';
  $('leak-wait').classList.add('hidden');
  $('leak-wait-reassure').classList.add('hidden');
  $('leak-wait-decision').classList.add('hidden');
  abort = null;
}
$('leak-wait-cancel').addEventListener('click', () => requestCancel($('leak-wait-cancel'), $('leak-wait-stage')));
$('leak-wait-keep').addEventListener('click', () => {
  decisionAck = true;
  $('leak-wait-decision').classList.add('hidden');
  const reassure = $('leak-wait-reassure');
  reassure.textContent = 'Keeping waiting for the live proof. '
    + 'If the Nym network stays thin, the failure will be shown '
    + 'honestly — nothing is sent directly as a fallback.';
  reassure.classList.remove('hidden');
});
$('leak-wait-recorded').addEventListener('click', () => {
  // Recorded proof while the live Leak Audit continues: switch
  // tabs WITHOUT cancelling, same as the Console wait card.
  decisionAck = true;
  $('leak-wait-decision').classList.add('hidden');
  const reassure = $('leak-wait-reassure');
  reassure.textContent = 'Live run continues in the background — '
    + 'come back to Leak Audit for its verdict. Recorded proof is '
    + 'labelled, not live.';
  reassure.classList.remove('hidden');
  activateTab('report');
  history.replaceState(null, '', '#report');
  const rec = $('recorded-details');
  if (rec) rec.open = true;
  $('recorded-evidence').scrollIntoView({ behavior: 'smooth', block: 'start' });
});

async function runTask(task) {
  setBusy(true);
  const signal = startWait(
    mode === 'shielded' ? 'Shielded request in progress' : 'Clearnet baseline in progress (labelled)',
    task.flows,
  );
  const results = {};
  const allEntries = [];
  try {
    for (const flowId of task.flows) {
      if (signal.aborted) break;
      stage(mode === 'shielded' ? `Step 3 of 3 · ${plainLabel(flowId)} through Nym — slower than direct, that is the privacy cost.` : `Baseline · ${plainLabel(flowId)} without Nym (labelled).`);
      const r = await runFlow(flowId, { mode, signal, onStage: stage, context: results, taskLabel: task.label });
      Object.assign(results, r);
      allEntries.push(...r.entries);
      flowDone(flowId, r.entries);
    }
  } finally {
    endWait();
    setBusy(false);
    // F1/chain-status is repeatable by design: same button, same
    // shielded route, fresh evidence each run (demo re-runs included).
    $('primary-send').textContent = 'Send shielded request again';
  }
  const el = $('task-result');
  el.textContent = signal.aborted ? cancelledVerdict(runtimeCached) : summarize(task.id, results, mode);
  el.classList.remove('hidden');
  renderProof();
}

// Primary CTA: one obvious first action. Always shielded, whatever the
// toggle says — the label promises shielded, so the route must be shielded.
$('primary-send').addEventListener('click', () => {
  setMode('shielded');
  runTask(TASKS.find((t) => t.id === 'chain-status'));
});

$('task-buttons').innerHTML = '';
for (const task of TASKS) {
  const btn = document.createElement('button');
  btn.className = 'btn';
  btn.textContent = task.label;
  btn.title = task.prompt;
  btn.addEventListener('click', () => runTask(task));
  $('task-buttons').appendChild(btn);
}


// Judge demo preset (Gemini highest-impact): one tap, complete
// rubric checklist. Labelled clearnet baseline (IP + F1/F2/F5
// latency) -> same flows shielded -> shielded IP -> bypass test
// automatic as the final step. Verdict template shared with the
// recorded-evidence panel (judge.js): PASS only if every item
// passes; failures stay pending in the checklist, never hidden,
// and shielded steps never fall back to clearnet.
function renderJudgeChecklist(check, networkStamp = null) {
  const icon = { pass: '✓', fail: '✗', pending: '◌' };
  return `${networkStamp ? `<p class="verdict-stamp">Network: ${escapeHtml(networkStamp)}</p>` : ''}<p class="judge-headline">${escapeHtml(check.headline)}</p>
    <ul class="judge-checklist">${check.items.map((i) => `
      <li class="judge-${i.status}"><strong>${icon[i.status]} ${escapeHtml(i.label)}</strong>
      — ${escapeHtml(i.detail)}</li>`).join('')}
    </ul>
    <table class="latency-table">
      <caption>Latency — clearnet baseline vs Nym (routing attempt time; one-time tunnel setup excluded, logged separately)</caption>
      <thead><tr><th>Flow</th><th>Clearnet</th><th>Nym</th><th>Privacy cost</th></tr></thead>
      <tbody>${check.latencyRows.map((r) => `<tr>
        <td>${escapeHtml(r.label)} (${r.id})</td><td>${r.clearnet}</td>
        <td>${r.shielded}</td><td>${r.overhead}</td></tr>`).join('')}
      </tbody>
    </table>
    <p class="meta">Evidence log + Routing Report below. Recorded past runs use this same checklist in the Report tab, labelled not live.</p>`;
}

$('judge-demo').addEventListener('click', async () => {
  setMode('shielded');
  setBusy(true);
  const signal = startWait('Judge demo — full proof sequence', ['F4', 'F1', 'F2', 'F5', 'BYPASS']);
  const el = $('task-result');
  el.classList.remove('hidden');
  el.textContent = 'Running judge demo…';
  const runNetwork = getNetwork();
  const flowData = {};
  const resultText = {
    F1: (r) => (r.blockNumber != null ? `${getNetwork().label} block ${r.blockNumber.toLocaleString()} returned via Nym.` : null),
    F2: (r) => (r.bnbUsd != null ? `BNB $${r.bnbUsd} returned via Nym.` : null),
    F5: (r) => (r.logQuery ? `${r.logQuery.matchCount} matching WBNB log(s) in blocks ${r.logQuery.fromBlock.toLocaleString()}–${r.logQuery.toBlock.toLocaleString()} via Nym (eth_getLogs, not an explorer).` : null),
  };
  try {
    stage('Baseline step · Checking the IP providers see WITHOUT Nym (labelled clearnet).');
    const clearIp = await runFlow('F4', { mode: 'clearnet', signal });
    for (const flowId of ['F1', 'F2', 'F5']) {
      if (signal.aborted) break;
      stage(`Baseline step · ${plainLabel(flowId)} WITHOUT Nym (labelled clearnet latency).`);
      const r = await runFlow(flowId, { mode: 'clearnet', signal });
      flowData[flowId] = { clearnetMs: entriesLatencyMs(r.entries) };
    }
    for (const flowId of ['F1', 'F2', 'F5']) {
      if (signal.aborted) break;
      stage(`Step 3 of 3 · ${plainLabel(flowId)} through Nym…`);
      const r = await runFlow(flowId, { mode: 'shielded', signal, onStage: stage });
      // Shared per-flow status (Today 2026-12-17): the Judge item,
      // header badge and Report pending all read the same latest
      // shielded evidence attempt from the log — this run's attempts
      // are the latest, so a failed F1 here is pending everywhere,
      // never verified from an earlier success or the clearnet
      // baseline. (A cancelled run renders no checklist at all.)
      const ok = flowStatusFromLog(getLog(), flowId, runNetwork.id) === 'verified';
      flowData[flowId] = {
        ...flowData[flowId],
        id: flowId,
        label: FLOWS.find((f) => f.id === flowId)?.plain,
        shieldedMs: entriesLatencyMs(r.entries),
        shieldedOk: ok,
        attempted: true,
        result: resultText[flowId](r),
      };
      flowDone(flowId, r.entries);
    }
    stage('Step 3 of 3 · IP comparison (F4) through Nym…');
    const shieldedIp = signal.aborted ? { ip: null, entries: [] }
      : await runFlow('F4', { mode: 'shielded', signal, onStage: stage });
    flowDone('F4', shieldedIp.entries?.length ? shieldedIp.entries : clearIp.entries);
    // Bypass denied: automatic final step, even when shielded steps
    // failed — it needs no tunnel, and skipping it would hide a
    // rubric item. Only a user cancel stops it.
    let bypass = { status: 'not-run' };
    if (!signal.aborted) {
      stage('Final step · Lockdown + bypass proof — declared and unapproved direct fetches must both be blocked by CSP…');
      bypass = await lockdownBypassProof(signal);
      const li = $('wait-BYPASS');
      if (li) {
        li.classList.add('done');
        li.classList.toggle('failed', bypass.status !== 'blocked');
        li.innerHTML = `${bypass.status === 'blocked' ? '✓' : '✗'} Lockdown bypass proof (declared + unapproved hosts denied) — final step <span class="ms">${escapeHtml(bypass.status)}</span>`;
      }
    }
    if (signal.aborted) {
      el.textContent = `Judge demo cancelled. ${cancelCopy(runtimeCached)} Nothing was sent directly as a fallback.`;
    } else {
      const check = judgeChecklist({
        source: 'live',
        ip: { clear: clearIp.ip, shielded: shieldedIp.ip },
        flows: ['F1', 'F2', 'F5'].map((id) => flowData[id] || { id, attempted: false }),
        bypass,
      });
      el.innerHTML = renderJudgeChecklist(check, `${runNetwork.label} · chain ${runNetwork.chainId}`);
      // Reliability history: verdict counts only, no IPs.
      const setup = [...lastLog].reverse().find((e) => e.kind === 'tunnel' && e.status === 'ready');
      recordDeviceRun({
        at: new Date().toISOString(), build: 'v0.4.22', network: runNetwork.id,
        verdict: check.verdict, passed: check.passed, total: check.total,
        tunnelSetupMs: setup?.latencyMs ?? null,
      });
    }
  } finally {
    endWait();
    setBusy(false);
    renderProof();
  }
});

// Leak Audit: clearnet baseline then shielded, both cancellable
// via the leak wait card above. Cancel stops the wait immediately;
// a cancelled run claims no source-IP proof either way.
$('leak-run').addEventListener('click', async () => {
  setBusy(true);
  const signal = startLeakWait();
  const verdict = $('leak-verdict');
  verdict.className = 'verdict muted';
  verdict.textContent = 'Running clearnet baseline, then shielded…';
  try {
    leakStage('Baseline step · Checking the IP providers see WITHOUT Nym (labelled clearnet).');
    const clear = await runFlow('F4', { mode: 'clearnet', signal, onStage: leakStage });
    $('leak-clearnet-ip').textContent = clear.ip || (signal.aborted ? '✗ Cancelled' : '✗ Failed');
    let shielded = { ip: null, entries: [] };
    if (!signal.aborted) {
      leakStage('Step 3 of 3 · IP comparison (F4) through Nym…');
      shielded = await runFlow('F4', { mode: 'shielded', signal, onStage: leakStage });
      $('leak-shielded-ip').textContent = shielded.ip || (signal.aborted ? '✗ Cancelled' : '✗ Failed');
    }
    if (signal.aborted) {
      verdict.className = 'verdict muted';
      verdict.textContent = `Leak Audit cancelled — no source-IP proof claimed from this run. ${cancelCopy(runtimeCached)}`;
    } else if (clear.ip && shielded.ip) {
      const differs = clear.ip !== shielded.ip;
      verdict.className = `verdict ${differs ? 'ok' : 'bad'}`;
      verdict.textContent = differs
        ? `✓ SOURCE IP CHANGED — providers see ${shielded.ip}, not ${clear.ip}.`
        : '✗ Same IP on both paths — routing evidence failed, reported honestly.';
    } else {
      verdict.className = 'verdict bad';
      verdict.textContent = `✗ ${!shielded.ip ? 'Shielded' : 'Clearnet'} IP echo failed — no source-IP proof this run. Failure is in the banner/log, not hidden. Retry: echo reliability depends on the mixnet exit.`;
    }
  } finally {
    endLeakWait();
    setBusy(false);
    renderProof();
  }
});

// Routing Report
const secs = (ms) => (ms != null ? `${(ms / 1000).toFixed(1)}s` : '—');

function flowStatus(f) {
  if (f.notConfigured) return { label: 'Not configured', cls: 'st-muted' };
  if (f.verified) return { label: '✓ Verified via Nym', cls: 'st-ok' };
  if (f.verifiedOtherNetwork) return { label: '◌ Verified on other network — pending here', cls: 'st-muted' };
  if (f.lastStatus === 'not-run') return { label: 'Not run', cls: 'st-muted' };
  return { label: `✗ Last run: ${f.lastStatus}`, cls: 'st-bad' };
}

// Mobile flow cards (GPT + Today): one card per flow, status prominent,
// clearnet comparison + technical detail behind tap-to-expand. No table,
// no horizontal overflow at 390px.
const fmtTime = (iso) => (iso ? new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—');

function renderRecorded() {
  const r = RECORDED_EVIDENCE;
  const liveState = getTunnelState();
  $('recorded-evidence').innerHTML = `
    <details class="report-section recorded-section" id="recorded-details">
    <summary>Recorded evidence — not live <span class="meta">v0.4.19 phone + Node captures</span></summary>
    <p class="muted small">Captured ${escapeHtml(r.capturedOn)}. ${escapeHtml(r.note)}</p><p class="muted small mono">Recorded content SHA-256 (canonical JSON of label+capturedOn+runs+judge; recomputed in unit tests): ${escapeHtml(r.contentSha256 || 'n/a')}</p><p class="muted small">${escapeHtml(r.reliability || '')}</p>
    <ul class="recorded-list">${r.runs.map((x) => `<li>
      <strong>${escapeHtml(x.flowId)} ${escapeHtml(x.flow)}</strong> · ${escapeHtml(x.at)} · build ${escapeHtml(x.build)}<br>
      <span class="mono">${escapeHtml(x.route)} · ${escapeHtml(x.latency)}</span><br>
      ${escapeHtml(x.result)}</li>`).join('')}
    </ul>
    <p class="muted small"><strong>Recorded scope:</strong> phone runs v0.4.19 testnet (97) + mainnet read-only (56) and v0.4.20 testnet Judge PASS 2026-12-19, earlier captures testnet, plus labelled Node record runs (not browser proof). F3 shielded success recorded via Kilo in the 2026-12-19 Node run (5/5); phone session 5/5 flows verified live 2026-12-19 incl. F3 Kilo.</p>
    ${renderJudgeChecklist(judgeChecklist(r.judge), 'BSC testnet · chain 97 (recorded)')}
    <p class="muted small" id="recorded-live-state"><strong>Current live state (separate):</strong> tunnel ${escapeHtml(liveState)}.
    If Nym topology is thin right now, that failure stays visible above — recorded runs never mask it.</p>
    <p class="muted small"><strong>Bypass check:</strong> ${escapeHtml(r.bypass.detail)}</p>
    <div class="row">
      <button id="recorded-live-retry" class="btn" ${abort ? 'disabled' : ''}>${abort ? 'Live run in progress…' : 'Live retry — fresh gateway (shielded F1+F2)'}</button>
      <button id="recorded-bypass" class="btn">Run bypass test</button>
    </div>
    </details>`;
  $('recorded-live-retry').addEventListener('click', () => {
    // Any active run (incl. Leak Audit) sets abort; primary-send
    // disabled is the busy signal for bypass/lockdown. Never double-run.
    if (abort || $('primary-send').disabled) return;
    armFreshGateway();
    document.querySelector('[data-tab="console"]').click();
    $('primary-send').click();
  });
  $('recorded-bypass').addEventListener('click', () => $('bypass-run').click());
}

// Flow-card detail fields, shared by renderReport (initial HTML)
// and applyReportSummary (in-place live update on every log entry,
// preserving expanded <details>). Detail previously went stale
// when Report was opened mid-run: trace/JSON/reliability/recorded
// live-state/enforcement only refreshed on tab switch
// (audit 2026-12-17).
function flowDetailFields(f) {
  const obs = f.lastObserved;
  const routingMs = obs ? (obs.routingMs ?? obs.latencyMs) : null;
  return {
    route: obs ? obs.route : `${f.declaredRoute} (declared)`,
    endpoint: obs?.detail || f.host,
    result: obs ? obs.status : 'not run',
    latency: obs
      ? `${secs(routingMs)} routing${obs.setupMs ? ` + ${secs(obs.setupMs)} tunnel setup` : ''}${f.medianShieldedMs != null ? ` · mixnet median ${secs(f.medianShieldedMs)}` : ''}`
      : '—',
    timestamp: fmtTime(obs?.at),
    trace: f.observations.length
      ? f.observations.map((e) => `${fmtTime(e.at)} · ${e.route} · ${e.status} · ${secs(e.latencyMs)} total${e.setupMs ? ` (incl. setup ${secs(e.setupMs)})` : ''} · ${e.detail || ''}`).join('\n')
      : 'No runs this session.',
    median: `Clearnet median: ${secs(f.medianClearnetMs)} · Shielded runs: ${f.shieldedOk}/${f.shieldedRuns} ok · Clearnet runs: ${f.clearnetRuns}`,
    json: JSON.stringify({ ...f, observations: undefined }, null, 2),
  };
}
function reliabilityMeta(rel) {
  return `${rel.pass} PASS / ${rel.partial} PARTIAL / ${rel.failed} FAILED of ${rel.totalRuns} runs`;
}
function reliabilityDetailHtml(rel) {
  return `<p class="muted small">${rel.passRate != null ? Math.round(rel.passRate * 100) : '—'}% PASS${rel.medianTunnelSetupMs != null ? ` · median tunnel setup ${(rel.medianTunnelSetupMs / 1000).toFixed(1)}s (this device)` : ''}. ${escapeHtml(rel.note)}</p>
    <ul class="recorded-list">${rel.runs.map((x) => `<li><strong>${escapeHtml(x.verdict)} ${escapeHtml(x.passed)}/${escapeHtml(x.total)} checklist</strong> · ${escapeHtml(x.at)} · ${escapeHtml(x.build)} · ${escapeHtml(x.network)} · ${escapeHtml(x.source)}</li>`).join('')}</ul>`;
}
function enforcementBypassHtml(r) {
  return `Bypass check: <strong>${escapeHtml(r.bypassCheck.status)}</strong>${r.bypassCheck.detail ? ` — ${escapeHtml(r.bypassCheck.detail)}` : ''}
      Detected direct attempts: ${r.bypassCheck.detectedAttempts}.`;
}

// Every Report number in one place, all from the single buildReport()
// proof: headline, Declared/Configured/Verified counts, pending list
// and per-flow status labels. Called on every log entry (via
// renderReportSummary in onLog) and by renderReport(), so opening
// Report mid-run can never mix counts from different moments
// (phone 10:33 mainnet: badge/headline 2/5, Verified(session) 3,
// pending listing already-verified flows).
function applyReportSummary(r) {
  const n = r.coverage.verifiedFlows;
  const network = getNetwork();
  $('live-scope').textContent = network.id === 'mainnet'
    ? 'BSC mainnet read-only (56), this session only; recorded testnet evidence is separate.'
    : 'BSC testnet (97), this session only; recorded testnet evidence is separate.';
  $('coverage-score').textContent = `${n} of ${r.coverage.configuredFlows} flows verified live this session`;
  $('coverage-score').classList.toggle('ok', n > 0);
  $('coverage-sub').textContent = 'Flow count (F1–F5), not the Judge checklist count (IP diff + F1/F2/F5 + CSP bypass).';
  $('report-claim').textContent = r.claim;
  $('count-declared').textContent = r.coverage.declaredFlows;
  $('count-configured').textContent = r.coverage.configuredFlows;
  $('count-verified').textContent = r.coverage.verifiedFlows;
  const pending = $('report-pending');
  pending.classList.toggle('hidden', r.pending.length === 0);
  pending.innerHTML = r.pending.length ? `
    <p class="pending-head">Pending — not yet evidence</p>
    <ul class="pending-list">${r.pending.map((p) => `<li><strong>${escapeHtml(p.label)}</strong> · ${escapeHtml(p.status)}</li>`).join('')}</ul>` : '';
  // Flow-card status/meta in place (preserves expanded <details>).
  for (const f of r.flows) {
    const st = flowStatus(f);
    const statusEl = document.querySelector(`[data-flow-status="${f.id}"]`);
    if (statusEl) { statusEl.textContent = st.label; statusEl.className = `flow-status ${st.cls}`; }
    const metaEl = document.querySelector(`[data-flow-meta="${f.id}"]`);
    if (metaEl) {
      const obs = f.lastObserved;
      metaEl.textContent = `${obs ? `${obs.route} · ${secs(obs.routingMs ?? obs.latencyMs)} · ${fmtTime(obs.at)}` : 'Not run this session'} · tap for detail`;
    }
    // Detail grid/trace/JSON in place: an expanded card opened
    // mid-run stays expanded and current, never stale.
    const fields = flowDetailFields(f);
    for (const [key, value] of Object.entries(fields)) {
      const el = document.querySelector(`[data-flow-detail-${key}="${f.id}"]`);
      if (el) el.textContent = value;
    }
  }
  // Enforcement + full JSON, reliability, recorded live-state:
  // same in-place live update, collapsed sections stay as the
  // user left them.
  const enfMeta = $('enforcement-meta');
  if (enfMeta) enfMeta.textContent = `bypass: ${r.bypassCheck.status}`;
  const enfText = $('enforcement-bypass-text');
  if (enfText) enfText.innerHTML = enforcementBypassHtml(r);
  const enfJson = $('enforcement-json');
  if (enfJson) enfJson.textContent = JSON.stringify(r, null, 2);
  const relMeta = $('reliability-meta');
  if (relMeta) relMeta.textContent = reliabilityMeta(r.reliability);
  const relDetail = $('reliability-detail');
  if (relDetail) relDetail.innerHTML = reliabilityDetailHtml(r.reliability);
  const liveStateEl = $('recorded-live-state');
  if (liveStateEl) {
    liveStateEl.innerHTML = `<strong>Current live state (separate):</strong> tunnel ${escapeHtml(getTunnelState())}. `
      + 'If Nym topology is thin right now, that failure stays visible above — recorded runs never mask it.';
  }
  const retryBtn = $('recorded-live-retry');
  if (retryBtn) {
    retryBtn.disabled = !!abort;
    retryBtn.textContent = abort ? 'Live run in progress…' : 'Live retry — fresh gateway (shielded F1+F2)';
  }
}

function renderReportSummary() {
  applyReportSummary(buildReport());
}

function renderReport() {
  const r = buildReport();
  applyReportSummary(r);
  renderRecorded();
  $('reliability-panel').innerHTML = `
    <details class="report-section">
    <summary>Reliability history <span class="meta" id="reliability-meta">${escapeHtml(reliabilityMeta(r.reliability))}</span></summary>
    <div id="reliability-detail">${reliabilityDetailHtml(r.reliability)}</div>
    </details>`;
  const cards = r.flows.map((f) => {
    const st = flowStatus(f);
    const obs = f.lastObserved;
    const d = flowDetailFields(f);
    return `<article class="flow-card">
      <details class="flow-details">
      <summary class="flow-summary">
        <span class="flow-summary-main"><strong>${escapeHtml(f.plain || f.name)}</strong> <span class="meta">${f.id}</span></span>
        <span class="flow-status ${st.cls}" data-flow-status="${f.id}">${st.label}</span>
        <span class="meta" data-flow-meta="${f.id}">${obs ? `${escapeHtml(obs.route)} · ${secs(obs.routingMs ?? obs.latencyMs)} · ${fmtTime(obs.at)}` : 'Not run this session'} · tap for detail</span>
      </summary>
      <h3>${escapeHtml(f.plain || f.name)} <span class="meta">(${f.id} · ${escapeHtml(f.name)})</span></h3>
      <dl class="flow-grid">
        <div><dt>Route</dt><dd data-flow-detail-route="${f.id}">${escapeHtml(d.route)}</dd></div>
        <div><dt>Endpoint</dt><dd class="mono" data-flow-detail-endpoint="${f.id}">${escapeHtml(d.endpoint)}</dd></div>
        <div><dt>Observed result</dt><dd data-flow-detail-result="${f.id}">${escapeHtml(d.result)}</dd></div>
        <div><dt>Latency</dt><dd data-flow-detail-latency="${f.id}">${escapeHtml(d.latency)}</dd></div>
        <div><dt>Timestamp</dt><dd data-flow-detail-timestamp="${f.id}">${escapeHtml(d.timestamp)}</dd></div>
      </dl>
      <details>
        <summary>Trace + JSON</summary>
        <pre class="trace" data-flow-detail-trace="${f.id}">${escapeHtml(d.trace)}</pre>
        <p class="flow-meta" data-flow-detail-median="${f.id}">${escapeHtml(d.median)}</p>
        <p class="flow-meta">${escapeHtml(f.purpose)}</p>
        <pre class="trace" data-flow-detail-json="${f.id}">${escapeHtml(d.json)}</pre>
      </details>
      </details>
    </article>`;
  }).join('');
  $('report-body').innerHTML = `
    <p class="section-label">Flows — tap one for detail</p>
    <div class="flow-cards">${cards}</div>
    <details class="report-section">
      <summary>Enforcement checks + full JSON <span class="meta" id="enforcement-meta">bypass: ${escapeHtml(r.bypassCheck.status)}</span></summary>
      <p class="muted small" id="enforcement-bypass-text">${enforcementBypassHtml(r)}</p>
      <p class="muted small">Exceptions declared: ${r.exceptions.map((e) => `${e.id} ${e.name} (${e.route})`).join('; ')}.</p>
      <pre class="trace" id="enforcement-json">${escapeHtml(JSON.stringify(r, null, 2))}</pre>
    </details>`;
  // Sections above were just (re)built; re-apply so every detail
  // element carries this same report, then onLog keeps them live.
  applyReportSummary(r);
}
$('report-run').addEventListener('click', async () => {
  setBusy(true);
  const signal = startWait('Running full Routing Report (shielded)', ['F1', 'F2', 'F4', 'F5', 'F3']);
  document.querySelector('[data-tab="console"]').click();
  try {
    const ctx = {};
    for (const flowId of ['F1', 'F2', 'F4', 'F5', 'F3']) {
      if (signal.aborted) break;
      stage(`Step 3 of 3 · ${plainLabel(flowId)} through Nym…`);
      const r = await runFlow(flowId, { mode: 'shielded', signal, onStage: stage, context: ctx, taskLabel: 'Routing Report' });
      Object.assign(ctx, r);
      flowDone(flowId, r.entries);
    }
    if (!signal.aborted) await lockdownBypassProof(signal);
  } finally {
    endWait();
    setBusy(false);
  }
  document.querySelector('[data-tab="report"]').click();
});
$('report-export').addEventListener('click', downloadReport);
$('bypass-run').addEventListener('click', async () => {
  setBusy(true);
  try { await lockdownBypassProof(); } finally { setBusy(false); }
  renderReport();
});

$('lockdown-run').addEventListener('click', async () => {
  const out = $('lockdown-verdict');
  out.textContent = 'Pinning entry gateways, applying stricter CSP (declared hosts removed), then probing a declared host directly…';
  try { await ensureGatewayPinning(); } catch { /* lockdown still applies; shielded flows fail closed, reload to retry pinning */ }
  applyClearnetLockdown();
  setBusy(true);
  try {
    const probe = await declaredHostProbe();
    out.textContent = probe.status === 'blocked'
      ? '✓ Lockdown proven: direct fetch to a declared provider host was blocked by CSP (securitypolicyviolation). Clearnet baseline now needs a reload; shielded flows continue via Nym.'
      : `Lockdown applied but NOT proven (${probe.status}): ${probe.detail} Reload to restore baseline.`;
  } finally { setBusy(false); renderReport(); }
});
renderNetwork();
renderTunnel();
renderProof();
renderReport();
const initialTab = location.hash.replace('#', '');
if (['console', 'leak', 'report', 'threat'].includes(initialTab)) activateTab(initialTab);
window.addEventListener('hashchange', () => {
  const name = location.hash.replace('#', '');
  if (['console', 'leak', 'report', 'threat'].includes(name)) activateTab(name);
});
