'use strict';

const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);
// Everything coming from agents is untrusted text → always escape before innerHTML.
const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const MAX_LIVE_POINTS = 360;
const state = { servers: [], serverId: null, tab: 'overview', charts: {}, sb: null, hub: null, timers: [] };

// ---------- helpers ----------
function bytes(n) {
  n = Number(n) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i === 0 ? 0 : 1) + ' ' + u[i];
}
const rate = (n) => bytes(n) + '/s';
function uptime(s) {
  s = Number(s) || 0;
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + 'd ' : '') + (h || d ? h + 'h ' : '') + m + 'm';
}
const tm = (iso) => iso ? new Date(iso).toLocaleString() : '–';
const hhmm = (iso) => new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
function level(p) { return p >= 90 ? 'bad' : p >= 75 ? 'warn' : ''; }
function setBar(id, p) { const el = $(id); el.style.width = Math.min(100, p) + '%'; el.className = level(p); }
function toast(msg, sev = 'warning') {
  const t = document.createElement('div');
  t.className = 'toast ' + sev; t.textContent = msg;
  $('#toasts').appendChild(t); setTimeout(() => t.remove(), 8000);
}

async function api(path, opts = {}) {
  const { data } = await state.sb.auth.getSession();
  if (!data.session) { showLogin(); throw new Error('Not signed in'); }
  const res = await fetch(path, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}), Authorization: 'Bearer ' + data.session.access_token }
  });
  if (res.status === 401) { await state.sb.auth.signOut(); throw new Error('Session expired'); }
  if (!res.ok) throw new Error((await res.text()) || res.statusText);
  return res.status === 204 ? null : res.json();
}

// ---------- auth / boot ----------
async function boot() {
  const cfg = await (await fetch('/api/config')).json();
  state.sb = supabase.createClient(cfg.supabaseUrl, cfg.anonKey);
  state.sb.auth.onAuthStateChange((evt) => { if (evt === 'SIGNED_OUT') showLogin(); });
  const { data } = await state.sb.auth.getSession();
  data.session ? startApp(data.session) : showLogin();
}

function showLogin() {
  state.timers.forEach(clearInterval); state.timers = [];
  if (state.hub) { state.hub.stop(); state.hub = null; }
  $('#app').classList.add('hidden'); $('#login').classList.remove('hidden');
}

$('#loginForm').addEventListener('submit', async (e) => {
  e.preventDefault(); $('#loginError').textContent = '';
  const { data, error } = await state.sb.auth.signInWithPassword({ email: $('#email').value, password: $('#password').value });
  if (error) { $('#loginError').textContent = error.message; return; }
  $('#password').value = ''; startApp(data.session);
});
$('#logout').addEventListener('click', () => state.sb.auth.signOut());

async function startApp(session) {
  $('#login').classList.add('hidden'); $('#app').classList.remove('hidden');
  $('#userEmail').textContent = session.user.email || '';
  initCharts();
  await loadServers(true);
  await connectHub();
  state.timers.push(setInterval(() => loadServers(false).catch(() => {}), 10000));
  state.timers.push(setInterval(() => refreshTab().catch(() => {}), 5000));
  refreshAlertBadge(); refreshIncBadge();
}

// ---------- tabs ----------
$('#nav').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-tab]'); if (!b) return;
  state.tab = b.dataset.tab;
  $$('#nav button').forEach((x) => x.classList.toggle('active', x === b));
  $$('.tab').forEach((t) => t.classList.add('hidden'));
  $('#tab-' + state.tab).classList.remove('hidden');
  refreshTab().catch((err) => toast(err.message));
});

async function refreshTab() {
  switch (state.tab) {
    case 'overview': return loadTopProcs();
    case 'processes': return loadProcesses();
    case 'network': return loadConnections();
    case 'incidents': return loadIncidents();
    case 'logs': return loadLogs();
    case 'alerts': return Promise.all([loadAlerts(), loadRules()]);
    case 'servers': return renderServers();
  }
}

// ---------- servers ----------
async function loadServers(first) {
  state.servers = await api('/api/servers');
  const sel = $('#serverSelect');
  const keep = state.serverId;
  sel.innerHTML = state.servers.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('');
  const has = state.servers.some((s) => s.id === keep);
  state.serverId = has ? keep : (state.servers[0]?.id ?? null);
  if (state.serverId) sel.value = state.serverId;
  const cur = state.servers.find((s) => s.id === state.serverId);
  const pill = $('#serverStatus');
  pill.textContent = cur ? cur.status : 'offline'; pill.className = 'pill ' + (cur?.status || 'offline');
  $('#empty').classList.toggle('hidden', state.servers.length > 0);
  $('#tab-' + state.tab).classList.toggle('hidden', state.servers.length === 0 && !['servers', 'alerts', 'incidents', 'logs'].includes(state.tab));
  if (state.tab === 'servers') renderServers();
  if ((first || !has) && state.serverId) await selectServer(state.serverId);
}

$('#serverSelect').addEventListener('change', (e) => selectServer(e.target.value));

async function selectServer(id) {
  if (state.hub && state.serverId && state.serverId !== id && state.hub.state === 'Connected')
    await state.hub.invoke('Unsubscribe', state.serverId).catch(() => {});
  state.serverId = id;
  if (state.hub && state.hub.state === 'Connected') await state.hub.invoke('Subscribe', id).catch(() => {});
  const cur = state.servers.find((s) => s.id === id);
  $('#serverStatus').textContent = cur?.status || 'offline'; $('#serverStatus').className = 'pill ' + (cur?.status || 'offline');
  $('#kHost').textContent = cur?.hostname ? cur.hostname + (cur.os ? ' · ' + cur.os : '') : '';
  await Promise.all([loadLatest(), loadHistory(), refreshTab()]).catch((e) => toast(e.message));
}

function renderServers() {
  $('#serverBody').innerHTML = state.servers.map((s) => `
    <tr><td>${esc(s.name)}</td><td>${esc(s.hostname || '–')}</td><td>${esc(s.os || '–')}</td>
    <td><span class="pill ${esc(s.status)}">${esc(s.status)}</span></td><td>${esc(tm(s.lastSeenAt))}</td>
    <td class="r"><button class="btn small danger" data-del="${esc(s.id)}">Delete</button></td></tr>`).join('')
    || '<tr><td colspan="6" class="muted">No servers</td></tr>';
}

$('#serverBody').addEventListener('click', async (e) => {
  const id = e.target.dataset.del; if (!id) return;
  const s = state.servers.find((x) => x.id === id);
  if (!confirm(`Delete "${s?.name}" and all its data?`)) return;
  try { await api('/api/servers/' + id, { method: 'DELETE' }); await loadServers(true); }
  catch (err) { toast(err.message); }
});

$('#addServer').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const r = await api('/api/servers', { method: 'POST', body: JSON.stringify({ name: $('#newServerName').value }) });
    $('#newServerName').value = '';
    $('#modalCmd').textContent =
      `python3 agent.py --url ${location.origin} --key ${r.agentKey}`;
    $('#modal').classList.remove('hidden');
    await loadServers(false);
  } catch (err) { toast(err.message); }
});
$('#copyCmd').addEventListener('click', () => navigator.clipboard.writeText($('#modalCmd').textContent).then(() => toast('Copied', 'ok')));
$('#closeModal').addEventListener('click', () => { $('#modal').classList.add('hidden'); $('#modalCmd').textContent = ''; });

// ---------- overview ----------
function applyMetric(m) {
  const disks = Array.isArray(m.diskList) ? m.diskList : [];
  const fullest = disks.reduce((a, d) => (d.percent > (a?.percent ?? -1) ? d : a), null);
  $('#kCpu').textContent = m.cpuPercent.toFixed(1) + '%'; setBar('#bCpu', m.cpuPercent);
  $('#kCores').textContent = m.cpuCores + ' cores';
  $('#kMem').textContent = m.memPercent.toFixed(1) + '%'; setBar('#bMem', m.memPercent);
  $('#kMemTxt').textContent = bytes(m.memUsed) + ' / ' + bytes(m.memTotal);
  $('#kDisk').textContent = fullest ? fullest.percent.toFixed(1) + '%' : '–'; setBar('#bDisk', fullest?.percent ?? 0);
  $('#kDiskTxt').textContent = fullest ? fullest.mount : '';
  $('#kNet').innerHTML = `↓ ${esc(rate(m.netRxBps))}<br>↑ ${esc(rate(m.netTxBps))}`;
  $('#kLoad').textContent = m.load1m != null ? 'Load 1m: ' + m.load1m.toFixed(2) : '';
  $('#kUp').textContent = uptime(m.uptimeS);
  $('#disks').innerHTML = disks.map((d) => `
    <div class="disk-row"><div class="row"><span>${esc(d.mount)}</span><span>${esc(bytes(d.used))} / ${esc(bytes(d.total))} (${d.percent.toFixed(0)}%)</span></div>
    <div class="bar"><i class="${level(d.percent)}" style="width:${Math.min(100, d.percent)}%"></i></div></div>`).join('')
    || '<span class="muted">No disk data</span>';
}

async function loadLatest() {
  if (!state.serverId) return;
  try {
    const m = await api(`/api/servers/${state.serverId}/metrics/latest`);
    applyMetric({ ...m, diskList: m.diskList });
  } catch { /* no data yet */ }
}

async function loadTopProcs() {
  if (!state.serverId) return;
  const rows = await api(`/api/servers/${state.serverId}/processes?sort=cpu&limit=5`);
  $('#topProcs').innerHTML = rows.map((p) => `<tr><td>${p.pid}</td><td>${esc(p.name)}</td>
    <td class="r">${p.cpuPercent.toFixed(1)}</td><td class="r">${esc(bytes(p.memBytes))}</td></tr>`).join('')
    || '<tr><td colspan="4" class="muted">No data</td></tr>';
}

// ---------- charts ----------
function mkChart(id, datasets, yMax, yFmt) {
  return new Chart($(id), {
    type: 'line',
    data: { labels: [], datasets: datasets.map(([label, color]) => ({
      label, data: [], borderColor: color, backgroundColor: color + '22', fill: true, pointRadius: 0, borderWidth: 2, tension: .25 })) },
    options: {
      animation: false, responsive: true, maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
      scales: {
        x: { ticks: { color: '#8b98a9', maxTicksLimit: 8 }, grid: { color: '#1c2230' } },
        y: { min: 0, max: yMax, ticks: { color: '#8b98a9', callback: yFmt }, grid: { color: '#263041' } }
      },
      plugins: { legend: { labels: { color: '#e6edf3' } },
        tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${yFmt ? yFmt(c.parsed.y) : c.parsed.y}` } } }
    }
  });
}
function initCharts() {
  Object.values(state.charts).forEach((c) => c.destroy());
  state.charts.usage = mkChart('#chUsage', [['CPU %', '#4f9cf9'], ['Memory %', '#3fb950']], 100, (v) => Number(v).toFixed(0) + '%');
  state.charts.net = mkChart('#chNet', [['Download', '#4f9cf9'], ['Upload', '#d29922']], undefined, (v) => rate(v));
}
async function loadHistory() {
  if (!state.serverId) return;
  const pts = await api(`/api/servers/${state.serverId}/metrics?minutes=${$('#range').value}`);
  const u = state.charts.usage, n = state.charts.net;
  u.data.labels = n.data.labels = pts.map((p) => hhmm(p.ts));
  u.data.datasets[0].data = pts.map((p) => p.cpuPercent);
  u.data.datasets[1].data = pts.map((p) => p.memPercent);
  n.data.datasets[0].data = pts.map((p) => p.netRxBps);
  n.data.datasets[1].data = pts.map((p) => p.netTxBps);
  u.update(); n.update();
}
$('#range').addEventListener('change', () => loadHistory().catch((e) => toast(e.message)));

function pushLive(m) {
  const u = state.charts.usage, n = state.charts.net, label = hhmm(m.ts);
  u.data.labels.push(label); n.data.labels.push(label);
  u.data.datasets[0].data.push(m.cpuPercent); u.data.datasets[1].data.push(m.memPercent);
  n.data.datasets[0].data.push(m.netRxBps); n.data.datasets[1].data.push(m.netTxBps);
  while (u.data.labels.length > MAX_LIVE_POINTS) {
    u.data.labels.shift(); n.data.labels.shift();
    u.data.datasets.forEach((d) => d.data.shift()); n.data.datasets.forEach((d) => d.data.shift());
  }
  u.update(); n.update();
}

// ---------- realtime (SignalR) ----------
async function connectHub() {
  state.hub = new signalR.HubConnectionBuilder()
    .withUrl('/hubs/metrics', { accessTokenFactory: async () => (await state.sb.auth.getSession()).data.session?.access_token || '' })
    .withAutomaticReconnect().build();

  state.hub.on('metrics', (m) => {
    if (m.serverId !== state.serverId) return;
    applyMetric(m); pushLive(m);
    $('#serverStatus').textContent = 'online'; $('#serverStatus').className = 'pill online';
  });
  state.hub.on('alert', (a) => { toast(`${a.serverName}: ${a.message}`, a.severity); refreshAlertBadge(); if (state.tab === 'alerts') loadAlerts(); });
  state.hub.on('incidentsChanged', () => { refreshIncBadge(); if (state.tab === 'incidents') loadIncidents().catch(() => {}); });
  state.hub.on('alertResolved', () => { refreshAlertBadge(); if (state.tab === 'alerts') loadAlerts(); });

  const live = (t, ok) => { $('#liveState').textContent = t; $('#liveState').style.color = ok ? '#3fb950' : ''; };
  state.hub.onreconnecting(() => live('reconnecting…', false));
  state.hub.onreconnected(async () => { live('● live', true); if (state.serverId) await state.hub.invoke('Subscribe', state.serverId); });
  state.hub.onclose(() => live('disconnected', false));

  try {
    await state.hub.start(); live('● live', true);
    if (state.serverId) await state.hub.invoke('Subscribe', state.serverId);
  } catch { live('disconnected', false); }
}

// ---------- processes ----------
let procTimer;
$('#procSearch').addEventListener('input', () => { clearTimeout(procTimer); procTimer = setTimeout(() => loadProcesses().catch(() => {}), 250); });
$('#procSort').addEventListener('change', () => loadProcesses().catch(() => {}));
async function loadProcesses() {
  if (!state.serverId) return;
  const q = encodeURIComponent($('#procSearch').value.trim());
  const rows = await api(`/api/servers/${state.serverId}/processes?sort=${$('#procSort').value}&limit=200&q=${q}`);
  $('#procBody').innerHTML = rows.map((p) => `<tr><td>${p.pid}</td><td>${esc(p.name)}</td><td>${esc(p.username || '–')}</td>
    <td>${esc(p.status || '–')}</td><td class="r">${p.cpuPercent.toFixed(1)}</td><td class="r">${esc(bytes(p.memBytes))}</td></tr>`).join('')
    || '<tr><td colspan="6" class="muted">No processes</td></tr>';
}

// ---------- network ----------
$('#connState').addEventListener('change', () => loadConnections().catch(() => {}));
async function loadConnections() {
  if (!state.serverId) return;
  const [all, rows] = await Promise.all([
    api(`/api/servers/${state.serverId}/connections?state=LISTEN`),
    api(`/api/servers/${state.serverId}/connections?state=${encodeURIComponent($('#connState').value)}`)
  ]);
  const ports = [...new Map(all.map((c) => [c.localPort, c])).values()].sort((a, b) => a.localPort - b.localPort);
  $('#ports').innerHTML = ports.map((c) => `<span class="chip">${c.localPort}${c.processName ? ' · ' + esc(c.processName) : ''}</span>`).join('')
    || '<span class="muted">No listening ports reported</span>';
  $('#connCount').textContent = rows.length + ' connections';
  $('#connBody').innerHTML = rows.map((c) => `<tr><td>${esc(c.localAddr)}:${c.localPort}</td>
    <td>${c.remoteAddr ? esc(c.remoteAddr) + ':' + (c.remotePort ?? '') : '–'}</td><td>${esc(c.state)}</td>
    <td>${c.pid ?? '–'}</td><td>${esc(c.processName || '–')}</td></tr>`).join('')
    || '<tr><td colspan="5" class="muted">No connections</td></tr>';
}

// ---------- alerts ----------
async function refreshAlertBadge() {
  try {
    const open = await api('/api/alerts?status=open&limit=500');
    const b = $('#alertBadge'); b.textContent = open.length; b.classList.toggle('hidden', open.length === 0);
  } catch { /* ignore */ }
}
$('#alertStatus').addEventListener('change', () => loadAlerts().catch(() => {}));
async function loadAlerts() {
  const status = $('#alertStatus').value;
  const rows = await api('/api/alerts?status=' + status);
  $('#alertBody').innerHTML = rows.map((a) => `<tr><td>${esc(tm(a.createdAt))}</td><td>${esc(a.serverName)}</td>
    <td><span class="sev ${esc(a.severity)}">${esc(a.severity)}</span></td><td>${esc(a.message)}</td>
    <td class="r">${a.status === 'open' ? `<button class="btn small" data-resolve="${esc(a.id)}">Resolve</button>` : esc(tm(a.resolvedAt))}</td></tr>`).join('')
    || '<tr><td colspan="5" class="muted">Nothing here 🎉</td></tr>';
  refreshAlertBadge();
}
$('#alertBody').addEventListener('click', async (e) => {
  const id = e.target.dataset.resolve; if (!id) return;
  try { await api(`/api/alerts/${id}/resolve`, { method: 'POST' }); await loadAlerts(); } catch (err) { toast(err.message); }
});

async function loadRules() {
  const rules = await api('/api/alert-rules');
  $('#ruleBody').innerHTML = rules.map((r) => `<tr data-rule="${esc(r.id)}"><td>${esc(r.metric)}</td>
    <td><input type="number" class="r-th" min="1" max="100" value="${r.threshold}"></td>
    <td><input type="number" class="r-du" min="0" max="3600" value="${r.durationS}" ${r.metric === 'disk' ? 'disabled' : ''}></td>
    <td><input type="checkbox" class="r-en" ${r.enabled ? 'checked' : ''}></td>
    <td class="r"><button class="btn small" data-save="${esc(r.id)}">Save</button></td></tr>`).join('');
}
$('#ruleBody').addEventListener('click', async (e) => {
  const id = e.target.dataset.save; if (!id) return;
  const tr = e.target.closest('tr');
  try {
    await api('/api/alert-rules/' + id, { method: 'PUT', body: JSON.stringify({
      threshold: Number(tr.querySelector('.r-th').value),
      durationS: Number(tr.querySelector('.r-du').value),
      enabled: tr.querySelector('.r-en').checked }) });
    toast('Rule saved', 'ok');
  } catch (err) { toast(err.message); }
});

// ---------- incidents ----------
async function refreshIncBadge() {
  try {
    const c = await api('/api/incidents/counts');
    const b = $('#incBadge'); b.textContent = c.open; b.classList.toggle('hidden', c.open === 0);
    return c;
  } catch { /* ignore */ }
}
['#incStatus', '#incSeverity', '#incThis'].forEach((id) => $(id).addEventListener('change', () => loadIncidents().catch(() => {})));
async function loadIncidents() {
  const q = new URLSearchParams({ status: $('#incStatus').value, limit: '200' });
  if ($('#incSeverity').value) q.set('severity', $('#incSeverity').value);
  if ($('#incThis').checked && state.serverId) q.set('serverId', state.serverId);
  const [rows, c] = await Promise.all([api('/api/incidents?' + q), refreshIncBadge()]);
  if (c) { $('#icOpen').textContent = c.open; $('#icCrit').textContent = c.critical; $('#icErr').textContent = c.error; $('#icWarn').textContent = c.warning; }
  $('#incCount').textContent = rows.length + ' shown';
  $('#incBody').innerHTML = rows.map((i) => `<tr data-inc="${esc(i.id)}" class="${state.incId === i.id ? 'sel' : ''}">
    <td><span class="sev ${esc(i.severity)}">${esc(i.severity)}</span></td>
    <td>${esc(i.extId)}</td><td>${esc(i.server)}</td>
    <td style="white-space:normal;min-width:220px">${esc(i.title)}</td><td>${esc(i.category)}</td><td>${esc(i.confidence)}</td>
    <td class="r">${Number(i.eventCount) || 0}</td><td>${esc(tm(i.lastSeen))}</td>
    <td><span class="pill ${i.status === 'resolved' || i.cleared ? 'online' : 'offline'}">${esc(i.cleared && i.status !== 'resolved' ? 'cleared' : i.status)}</span></td></tr>`).join('')
    || '<tr><td colspan="9" class="muted">No incidents 🎉</td></tr>';
  if (state.incId) showIncident(state.incId, true).catch(() => {});
}
$('#incBody').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-inc]'); if (!tr) return;
  state.incId = tr.dataset.inc;
  $$('#incBody tr').forEach((x) => x.classList.toggle('sel', x === tr));
  showIncident(state.incId).catch((err) => toast(err.message));
});
async function showIncident(id, quiet) {
  const i = await api('/api/incidents/' + encodeURIComponent(id));
  const box = $('#incDetail');
  const list = (a) => (a && a.length ? a : []);
  box.innerHTML = `<div class="inc-detail">
    <div class="card-head"><h3><span class="sev ${esc(i.severity)}">${esc(i.severity)}</span> ${esc(i.extId)} — ${esc(i.title)}</h3>
      <button class="btn small" id="incClose">Close</button></div>
    <div class="muted small">${esc(i.server)} · ${esc(i.category)} · ${esc(i.status)} · first ${esc(tm(i.firstSeen))} · last ${esc(tm(i.lastSeen))} · ${Number(i.eventCount) || 0} event(s)${i.recurring ? ' · recurring ×' + Number(i.recurring) : ''}</div>
    <h4>Root cause</h4><p>${esc(i.rootCause)}</p>
    <div class="muted small">Confidence: ${esc(i.confidence)}${i.confidenceReason ? ' — ' + esc(i.confidenceReason) : ''}</div>
    ${i.impact ? `<h4>Impact</h4><p>${esc(i.impact)}</p>` : ''}
    ${list(i.affected).length ? `<h4>Affected</h4><p>${list(i.affected).map(esc).join(', ')}</p>` : ''}
    ${list(i.checks).length ? `<h4>Suggested checks (run by hand — the dashboard never executes anything)</h4>${list(i.checks).map((c) =>
      `<div>${esc(c.title)}</div><div class="cmd">${esc(c.command)}</div>`).join('')}` : ''}
    ${list(i.evidence).length ? `<h4>Evidence</h4><pre>${list(i.evidence).map((e) =>
      esc(`${e.ts} [${e.role}] ${e.source}${e.unit ? '/' + e.unit : ''}: ${e.message}`)).join('\n')}</pre>` : ''}
  </div>`;
  box.classList.remove('hidden');
  $('#incClose').addEventListener('click', () => { state.incId = null; box.classList.add('hidden'); loadIncidents().catch(() => {}); });
  if (!quiet) box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ---------- logs ----------
let logTimer;
$('#logSearch').addEventListener('input', () => { clearTimeout(logTimer); logTimer = setTimeout(() => loadLogs().catch(() => {}), 300); });
['#logLevel', '#logRange', '#logAll'].forEach((id) => $(id).addEventListener('change', () => loadLogs().catch(() => {})));
async function loadLogs() {
  const q = new URLSearchParams({ level: $('#logLevel').value, minutes: $('#logRange').value, limit: '300' });
  if ($('#logSearch').value.trim()) q.set('q', $('#logSearch').value.trim());
  if (!$('#logAll').checked) { if (!state.serverId) return; q.set('serverId', state.serverId); }
  const rows = await api('/api/logs?' + q);
  $('#logCount').textContent = rows.length + ' lines' + (rows.length >= 300 ? ' (latest 300)' : '');
  $('#logBody').innerHTML = rows.map((l) => `<tr><td>${esc(tm(l.ts))}</td><td class="lv-${esc(l.level)}">${esc(l.level)}</td>
    <td>${esc(l.serverName)}</td><td>${esc(l.source)}${l.unit ? ' · ' + esc(l.unit) : ''}${l.pid ? ' [' + Number(l.pid) + ']' : ''}</td><td>${esc(l.message)}</td></tr>`).join('')
    || '<tr><td colspan="5" class="muted">No log lines in this range</td></tr>';
}

boot().catch((e) => { document.body.textContent = 'Failed to start: ' + e.message; });
