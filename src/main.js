import { TASKS, runFlow, summarize } from './agent.js';
import { FLOWS } from './flows.js';
import { installLeakGuard, bypassTest, onLog, getTunnelState } from './gateway.js';
import { buildReport, downloadReport } from './report.js';

installLeakGuard();

const $ = (id) => document.getElementById(id);
let mode = 'shielded';
let abort = null;
let waitTimer = null;

// Tabs
document.querySelectorAll('.tabbar button').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tabbar button').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.id === `tab-${btn.dataset.tab}`));
    if (btn.dataset.tab === 'report') renderReport();
  });
});

// Mode toggle
function setMode(next) {
  mode = next;
  $('mode-shielded').classList.toggle('active', mode === 'shielded');
  $('mode-clearnet').classList.toggle('active', mode === 'clearnet');
  $('mode-clearnet').classList.toggle('clearnet', mode === 'clearnet');
}
$('mode-shielded').addEventListener('click', () => setMode('shielded'));
$('mode-clearnet').addEventListener('click', () => setMode('clearnet'));

// Tunnel pill + flow log
function renderTunnel() {
  const state = getTunnelState();
  const pill = $('tunnel-pill');
  pill.textContent = `Tunnel: ${state}`;
  pill.className = `pill pill-${state}`;
}
onLog((entry, log) => {
  renderTunnel();
  $('flow-log').innerHTML = [...log].reverse().slice(0, 30).map((e) => {
    const cls = e.status === 'ok' || e.status === 'ready' || e.status === 'blocked' ? 'ok'
      : e.status === 'failed' || e.status === 'not-blocked' ? 'bad' : '';
    const label = e.flowId || e.kind;
    return `<li><span class="${cls}">${label} · ${e.route} · ${e.status}</span> · ${(e.latencyMs / 1000).toFixed(1)}s · ${e.detail || ''}</li>`;
  }).join('');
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
  li.innerHTML = `${ok ? '✓' : '✗'} ${id} <span class="ms">${(ms / 1000).toFixed(1)}s</span>`;
}
function endWait() {
  clearInterval(waitTimer);
  $('wait-state').classList.add('hidden');
  abort = null;
}
$('wait-cancel').addEventListener('click', () => abort?.abort());

async function runTask(task) {
  $('task-result').classList.add('hidden');
  const signal = startWait(
    mode === 'shielded' ? 'Shielded request in progress' : 'Clearnet baseline in progress (labelled)',
    task.flows,
  );
  const results = {};
  for (const flowId of task.flows) {
    if (signal.aborted) break;
    stage(`Running ${flowId} ${mode === 'shielded' ? 'through Nym mixnet' : 'over clearnet'} — routing adds latency, this is expected.`);
    const r = await runFlow(flowId, { mode, signal, onStage: stage });
    Object.assign(results, r);
    flowDone(flowId, r.entries);
  }
  endWait();
  const el = $('task-result');
  el.textContent = signal.aborted ? 'Cancelled. Note: a request already inside the tunnel runs to completion; its result is discarded.' : summarize(task.id, results, mode);
  el.classList.remove('hidden');
}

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
  $('leak-verdict').textContent = 'Running clearnet baseline, then shielded…';
  const clear = await runFlow('F4', { mode: 'clearnet' });
  $('leak-clearnet-ip').textContent = clear.ip || 'failed';
  const shielded = await runFlow('F4', { mode: 'shielded', onStage: (s) => { $('leak-verdict').textContent = s; } });
  $('leak-shielded-ip').textContent = shielded.ip || 'failed';
  $('leak-verdict').textContent = clear.ip && shielded.ip
    ? (clear.ip !== shielded.ip
      ? `✓ Source IP differs: providers see ${shielded.ip}, not ${clear.ip}.`
      : '✗ Same IP on both paths — routing evidence failed, reported honestly.')
    : 'One path failed. See flow log.';
});

// Routing Report
function renderReport() {
  const r = buildReport();
  $('coverage-score').textContent = `${r.coverage.shieldedOkFlows}/${r.coverage.configuredFlows}`;
  const rows = r.flows.map((f) => `<tr>
    <td>${f.id}</td><td>${f.name}</td><td>${f.declaredRoute}${f.notConfigured ? ' (not configured)' : ''}</td>
    <td>${f.lastStatus}</td>
    <td>${f.medianShieldedMs != null ? (f.medianShieldedMs / 1000).toFixed(1) + 's' : '—'}</td>
    <td>${f.medianClearnetMs != null ? (f.medianClearnetMs / 1000).toFixed(1) + 's' : '—'}</td>
  </tr>`).join('');
  $('report-body').innerHTML = `
    <table><thead><tr><th>Flow</th><th>Name</th><th>Route</th><th>Last</th><th>Mixnet median</th><th>Clearnet median</th></tr></thead>
    <tbody>${rows}</tbody></table>
    <p class="muted">Bypass check: <strong>${r.bypassCheck.status}</strong>${r.bypassCheck.detail ? ` — ${r.bypassCheck.detail}` : ''}
    Detected direct attempts: ${r.bypassCheck.detectedAttempts}.</p>
    <p class="muted">Exceptions declared: ${r.exceptions.map((e) => `${e.id} ${e.name} (${e.route})`).join('; ')}.</p>`;
}
$('report-run').addEventListener('click', async () => {
  const signal = startWait('Running full Routing Report (shielded)', ['F1', 'F2', 'F4', 'F5']);
  document.querySelector('[data-tab="console"]').click();
  for (const flowId of ['F1', 'F2', 'F4', 'F5']) {
    if (signal.aborted) break;
    stage(`Running ${flowId} through Nym mixnet…`);
    const r = await runFlow(flowId, { mode: 'shielded', signal, onStage: stage });
    flowDone(flowId, r.entries);
  }
  await bypassTest();
  endWait();
  document.querySelector('[data-tab="report"]').click();
});
$('report-export').addEventListener('click', downloadReport);
$('bypass-run').addEventListener('click', async () => { await bypassTest(); renderReport(); });

renderTunnel();
renderReport();
