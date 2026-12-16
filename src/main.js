import { TASKS, runFlow, summarize } from './agent.js';
import { FLOWS } from './flows.js';
import { installLeakGuard, bypassTest, onLog, getTunnelState, onTunnelState, TUNNEL_COPY } from './gateway.js';
import { buildReport, downloadReport, proofFromLog } from './report.js';
import { RECORDED_EVIDENCE } from './recorded.js';

installLeakGuard();

const $ = (id) => document.getElementById(id);
let mode = 'shielded';
let abort = null;
let waitTimer = null;

// Tabs (hash deep-linkable: #console #leak #report #threat)
function activateTab(name) {
  document.querySelectorAll('.tabbar button').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === name);
    if (b.dataset.tab === name) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.id === `tab-${name}`));
  if (name === 'report') renderReport();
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
function renderLog() {
  const entries = [...lastLog].reverse();
  const shown = logExpanded ? entries : entries.slice(0, 5);
  $('flow-log').innerHTML = shown.length ? shown.map((e) => {
    const cls = e.status === 'ok' || e.status === 'ready' || e.status === 'blocked' ? 'ok'
      : e.status === 'failed' || e.status === 'not-blocked' ? 'bad' : '';
    const label = e.flowId || e.kind;
    return `<li><span class="${cls}">${escapeHtml(label)} · ${escapeHtml(e.route)} · ${escapeHtml(e.status)}</span> · ${(e.latencyMs / 1000).toFixed(1)}s · ${escapeHtml(e.detail || '')}</li>`;
  }).join('') : '<li class="empty">No flows yet. Nothing has left this page.</li>';
  const toggle = $('log-toggle');
  toggle.classList.toggle('hidden', entries.length <= 5);
  toggle.textContent = logExpanded ? 'Show latest 5' : `View all (${entries.length})`;
}
$('log-toggle').addEventListener('click', () => { logExpanded = !logExpanded; renderLog(); });

function renderFailure(entry) {
  const banner = $('failure-banner');
  if (entry.status === 'failed') {
    bannerFlow = entry.flowId;
    const attempt = /\(attempt (\d+)\/(\d+)\)/.exec(entry.detail || '');
    const retryNote = attempt && Number(attempt[1]) < Number(attempt[2])
      ? `Fallback retry ${Number(attempt[1]) + 1}/${attempt[2]} runs automatically — watch the stage above.`
      : attempt
        ? 'All declared fallback endpoints failed this run. No clearnet fallback was used. Retry the shielded request — recovery is single-flight and bounded.'
        : 'See the flow log and Routing Report for the full evidence.';
    banner.innerHTML = `<strong>⚠ ${escapeHtml(entry.flowId || entry.kind)} ${escapeHtml(entry.route)} failed</strong>
      · ${(entry.latencyMs / 1000).toFixed(1)}s<br>
      <span class="mono">${escapeHtml(entry.detail || '')}</span><br>${retryNote}`;
    banner.classList.remove('hidden');
  } else if (entry.status === 'ok' && entry.flowId && entry.flowId === bannerFlow) {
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
  const proof = proofFromLog(lastLog);
  const hasTaskResult = !$('task-result').classList.contains('hidden');
  $('proof-empty').classList.toggle('hidden', proof.hasProof || hasTaskResult);
  const summary = $('proof-summary');
  summary.classList.toggle('hidden', !proof.hasProof);
  if (proof.hasProof) {
    const n = proof.verifiedShieldedFlows;
    summary.innerHTML = `
      <p class="proof-head">${n} shielded flow${n === 1 ? '' : 's'} verified${proof.verifiedFlowIds.length ? ` (${proof.verifiedFlowIds.join(', ')})` : ''}</p>
      <ul class="proof-latest">${proof.latest.map((e) => `
        <li><span class="${e.status === 'ok' ? 'ok' : e.status === 'failed' ? 'bad' : ''}">${escapeHtml(e.flowId)} · ${escapeHtml(e.route)} · ${escapeHtml(e.status)}</span>
        · ${(e.latencyMs / 1000).toFixed(1)}s · ${escapeHtml(e.detail || '')}</li>`).join('')}
      </ul>
      <p class="meta">Same evidence as the Flow log and Routing Report. Verified = a successful mixnet request this session; it does not prove every possible request is leak-free.</p>`;
  }
  $('proof-card').classList.toggle('has-failure', proof.latestFailed);
  $('proof-card').classList.toggle('has-result', proof.anyOk && !proof.latestFailed);
}

onLog((entry, log) => {
  renderTunnel();
  lastLog = log;
  renderLog();
  renderFailure(entry);
  renderProof();
});

// Legible wait state: stage + elapsed + cancel, no fake progress bar.
function startWait(title, flowIds) {
  $('wait-state').classList.remove('hidden');
  $('wait-title').textContent = title;
  $('wait-flows').innerHTML = flowIds.map((id) => {
    const f = FLOWS.find((x) => x.id === id);
    return `<li id="wait-${id}">◌ ${id} ${f ? f.name : ''}</li>`;
  }).join('');
  const started = Date.now();
  clearInterval(waitTimer);
  waitTimer = setInterval(() => {
    $('wait-elapsed').textContent = `${((Date.now() - started) / 1000).toFixed(1)}s`;
  }, 100);
  abort = new AbortController();
  return abort.signal;
}
function stage(text) { $('wait-stage').textContent = text; }
function flowDone(id, entries) {
  const li = $(`wait-${id}`);
  if (!li) return;
  const ok = entries.some((e) => e.status === 'ok');
  const ms = entries.reduce((a, e) => a + e.latencyMs, 0);
  li.classList.add('done');
  li.classList.toggle('failed', !ok);
  li.innerHTML = `${ok ? '✓' : '✗'} ${id} <span class="ms">${(ms / 1000).toFixed(1)}s${ok ? '' : ' · failed, see banner below'}</span>`;
}

// One request at a time: disable competing actions while a run is active.
function setBusy(busy) {
  for (const id of ['primary-send', 'leak-run', 'report-run', 'bypass-run']) {
    const el = $(id);
    if (el) el.disabled = busy;
  }
  document.querySelectorAll('#task-buttons .btn').forEach((b) => { b.disabled = busy; });
}
function endWait() {
  clearInterval(waitTimer);
  $('wait-state').classList.add('hidden');
  abort = null;
}
$('wait-cancel').addEventListener('click', () => abort?.abort());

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
      stage(`Running ${flowId} ${mode === 'shielded' ? 'through Nym mixnet' : 'over clearnet'} — routing adds latency, this is expected.`);
      const r = await runFlow(flowId, { mode, signal, onStage: stage });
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
  el.textContent = signal.aborted ? 'Cancelled. Note: a request already inside the tunnel runs to completion; its result is discarded.' : summarize(task.id, results, mode);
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

// Leak Audit
$('leak-run').addEventListener('click', async () => {
  setBusy(true);
  const verdict = $('leak-verdict');
  verdict.className = 'verdict muted';
  verdict.textContent = 'Running clearnet baseline, then shielded…';
  try {
    const clear = await runFlow('F4', { mode: 'clearnet' });
    $('leak-clearnet-ip').textContent = clear.ip || '✗ Failed';
    const shielded = await runFlow('F4', {
      mode: 'shielded',
      onStage: (s) => { verdict.textContent = s; },
    });
    $('leak-shielded-ip').textContent = shielded.ip || '✗ Failed';
    if (clear.ip && shielded.ip) {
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
    setBusy(false);
  }
});

// Routing Report
const secs = (ms) => (ms != null ? `${(ms / 1000).toFixed(1)}s` : '—');

function flowStatus(f) {
  if (f.notConfigured) return { label: 'Not configured', cls: 'st-muted' };
  if (f.verified) return { label: '✓ Verified — executed via Nym mixnet', cls: 'st-ok' };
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
    <p class="section-label" style="margin-top:0">Recorded evidence — recorded, not live</p>
    <p class="muted small">Captured ${escapeHtml(r.capturedOn)}. ${escapeHtml(r.note)}</p>
    <ul class="recorded-list">${r.runs.map((x) => `<li>
      <strong>${escapeHtml(x.flowId)} ${escapeHtml(x.flow)}</strong> · ${escapeHtml(x.at)} · build ${escapeHtml(x.build)}<br>
      <span class="mono">${escapeHtml(x.route)} · ${escapeHtml(x.latency)}</span><br>
      ${escapeHtml(x.result)}</li>`).join('')}
    </ul>
    <p class="muted small"><strong>Current live state (separate):</strong> tunnel ${escapeHtml(liveState)}.
    If Nym topology is thin right now, that failure stays visible above — recorded runs never mask it.</p>
    <p class="muted small"><strong>Bypass denied:</strong> ${escapeHtml(r.bypass.detail)}</p>
    <div class="row">
      <button id="recorded-live-retry" class="btn">Live retry (shielded F1+F2)</button>
      <button id="recorded-bypass" class="btn">Run bypass test</button>
    </div>`;
  $('recorded-live-retry').addEventListener('click', () => {
    document.querySelector('[data-tab="console"]').click();
    $('primary-send').click();
  });
  $('recorded-bypass').addEventListener('click', () => $('bypass-run').click());
}

function renderReport() {
  const r = buildReport();
  const n = r.coverage.verifiedFlows;
  // Lead with the verified count (Today hierarchy), narrow claim under it.
  $('coverage-score').textContent = `${n} shielded flow${n === 1 ? '' : 's'} verified`;
  $('coverage-sub').textContent = `of ${r.coverage.configuredFlows} configured · ${r.claim}`;
  $('count-declared').textContent = r.coverage.declaredFlows;
  $('count-configured').textContent = r.coverage.configuredFlows;
  $('count-verified').textContent = r.coverage.verifiedFlows;
  const pending = $('report-pending');
  pending.classList.toggle('hidden', r.pending.length === 0);
  pending.innerHTML = r.pending.length ? `
    <p class="section-label" style="margin-top:0">Pending — not yet evidence</p>
    <ul class="pending-list">${r.pending.map((p) => `<li><strong>${escapeHtml(p.label)}</strong> · ${escapeHtml(p.status)}</li>`).join('')}</ul>` : '';
  renderRecorded();
  const cards = r.flows.map((f) => {
    const st = flowStatus(f);
    const obs = f.lastObserved;
    const trace = f.observations.length
      ? f.observations.map((e) => `${fmtTime(e.at)} · ${e.route} · ${e.status} · ${secs(e.latencyMs)} · ${e.detail || ''}`).join('\n')
      : 'No runs this session.';
    return `<article class="flow-card">
      <div class="flow-head">
        <h3>${f.id} · ${f.name}</h3>
        <span class="flow-status ${st.cls}">${st.label}</span>
      </div>
      <dl class="flow-grid">
        <div><dt>Route</dt><dd>${obs ? escapeHtml(obs.route) : `${f.declaredRoute} (declared)`}</dd></div>
        <div><dt>Endpoint</dt><dd class="mono">${escapeHtml(obs?.detail || f.host)}</dd></div>
        <div><dt>Observed result</dt><dd>${obs ? escapeHtml(obs.status) : 'not run'}</dd></div>
        <div><dt>Latency</dt><dd>${obs ? secs(obs.latencyMs) : '—'}${f.medianShieldedMs != null ? ` · mixnet median ${secs(f.medianShieldedMs)}` : ''}</dd></div>
        <div><dt>Timestamp</dt><dd>${fmtTime(obs?.at)}</dd></div>
      </dl>
      <details>
        <summary>Trace + JSON</summary>
        <pre class="trace">${escapeHtml(trace)}</pre>
        <p class="flow-meta">Clearnet median: ${secs(f.medianClearnetMs)}
          · Shielded runs: ${f.shieldedOk}/${f.shieldedRuns} ok
          · Clearnet runs: ${f.clearnetRuns}</p>
        <p class="flow-meta">${escapeHtml(f.purpose)}</p>
        <pre class="trace">${escapeHtml(JSON.stringify({ ...f, observations: undefined }, null, 2))}</pre>
      </details>
    </article>`;
  }).join('');
  $('report-body').innerHTML = `
    <div class="flow-cards">${cards}</div>
    <p class="muted">Bypass check: <strong>${r.bypassCheck.status}</strong>${r.bypassCheck.detail ? ` — ${escapeHtml(r.bypassCheck.detail)}` : ''}
    Detected direct attempts: ${r.bypassCheck.detectedAttempts}.</p>
    <p class="muted">Exceptions declared: ${r.exceptions.map((e) => `${e.id} ${e.name} (${e.route})`).join('; ')}.</p>
    <details>
      <summary>Full report JSON</summary>
      <pre class="trace">${escapeHtml(JSON.stringify(r, null, 2))}</pre>
    </details>`;
}
$('report-run').addEventListener('click', async () => {
  setBusy(true);
  const signal = startWait('Running full Routing Report (shielded)', ['F1', 'F2', 'F4', 'F5']);
  document.querySelector('[data-tab="console"]').click();
  try {
    for (const flowId of ['F1', 'F2', 'F4', 'F5']) {
      if (signal.aborted) break;
      stage(`Running ${flowId} through Nym mixnet…`);
      const r = await runFlow(flowId, { mode: 'shielded', signal, onStage: stage });
      flowDone(flowId, r.entries);
    }
    if (!signal.aborted) await bypassTest();
  } finally {
    endWait();
    setBusy(false);
  }
  document.querySelector('[data-tab="report"]').click();
});
$('report-export').addEventListener('click', downloadReport);
$('bypass-run').addEventListener('click', async () => {
  setBusy(true);
  try { await bypassTest(); } finally { setBusy(false); }
  renderReport();
});

renderTunnel();
renderProof();
renderReport();
const initialTab = location.hash.replace('#', '');
if (['console', 'leak', 'report', 'threat'].includes(initialTab)) activateTab(initialTab);
window.addEventListener('hashchange', () => {
  const name = location.hash.replace('#', '');
  if (['console', 'leak', 'report', 'threat'].includes(name)) activateTab(name);
});
