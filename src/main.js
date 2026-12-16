import { TASKS, runFlow, summarize } from './agent.js';
import { FLOWS } from './flows.js';
import { installLeakGuard, bypassTest, onLog, getTunnelState, onTunnelState, TUNNEL_COPY } from './gateway.js';
import { buildReport, downloadReport } from './report.js';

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
        ? 'All declared fallback endpoints failed this run. Retry, or choose the labelled clearnet baseline.'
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
onLog((entry, log) => {
  renderTunnel();
  lastLog = log;
  renderLog();
  renderFailure(entry);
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
  }
  const el = $('task-result');
  el.textContent = signal.aborted ? 'Cancelled. Note: a request already inside the tunnel runs to completion; its result is discarded.' : summarize(task.id, results, mode);
  el.classList.remove('hidden');
  $('proof-empty').classList.add('hidden');
  const failed = allEntries.some((e) => e.status === 'failed');
  $('proof-card').classList.toggle('has-failure', failed);
  $('proof-card').classList.toggle('has-result', !failed && !signal.aborted);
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
  if (f.verified) return { label: '✓ Verified via mixnet', cls: 'st-ok' };
  if (f.lastStatus === 'not-run') return { label: 'Not run', cls: 'st-muted' };
  return { label: `✗ Last run: ${f.lastStatus}`, cls: 'st-bad' };
}

// Mobile flow cards (GPT + Today): one card per flow, status prominent,
// clearnet comparison + technical detail behind tap-to-expand. No table,
// no horizontal overflow at 390px.
function renderReport() {
  const r = buildReport();
  $('coverage-score').textContent = `${r.coverage.verifiedFlows}/${r.coverage.configuredFlows}`;
  $('count-declared').textContent = r.coverage.declaredFlows;
  $('count-configured').textContent = r.coverage.configuredFlows;
  $('count-verified').textContent = r.coverage.verifiedFlows;
  const cards = r.flows.map((f) => {
    const st = flowStatus(f);
    return `<article class="flow-card">
      <div class="flow-head">
        <h3>${f.id} · ${f.name}</h3>
        <span class="flow-status ${st.cls}">${st.label}</span>
      </div>
      <p class="flow-meta">Route: ${f.declaredRoute}${f.notConfigured ? ' (not configured)' : ''}
        · Last shielded: ${secs(f.lastShieldedMs)}
        · Mixnet median: ${secs(f.medianShieldedMs)}</p>
      <details>
        <summary>Clearnet comparison + details</summary>
        <p class="flow-meta">Clearnet median: ${secs(f.medianClearnetMs)}
          · Shielded runs: ${f.shieldedOk}/${f.shieldedRuns} ok
          · Clearnet runs: ${f.clearnetRuns}</p>
        <p class="flow-meta mono">${f.host}</p>
        <p class="flow-meta">${f.purpose}</p>
        ${f.lastAt ? `<p class="flow-meta">Last shielded run: ${f.lastAt}</p>` : ''}
      </details>
    </article>`;
  }).join('');
  $('report-body').innerHTML = `
    <div class="flow-cards">${cards}</div>
    <p class="muted">Bypass check: <strong>${r.bypassCheck.status}</strong>${r.bypassCheck.detail ? ` — ${r.bypassCheck.detail}` : ''}
    Detected direct attempts: ${r.bypassCheck.detectedAttempts}.</p>
    <p class="muted">Exceptions declared: ${r.exceptions.map((e) => `${e.id} ${e.name} (${e.route})`).join('; ')}.</p>`;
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
renderReport();
const initialTab = location.hash.replace('#', '');
if (['console', 'leak', 'report', 'threat'].includes(initialTab)) activateTab(initialTab);
window.addEventListener('hashchange', () => {
  const name = location.hash.replace('#', '');
  if (['console', 'leak', 'report', 'threat'].includes(name)) activateTab(name);
});
