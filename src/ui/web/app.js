// Opsis interface. No target content is ever interpreted as HTML.
import { layout } from './graph.js';
import { tokens, langOf } from './syntax.js';

const $ = (s, r = document) => r.querySelector(s);
const el = (tag, props = {}, ...kids) => { const n = document.createElement(tag); for (const [k, v] of Object.entries(props)) { if (v === undefined || v === null || v === false) continue; if (k === 'class') n.className = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else if (k === 'data') Object.assign(n.dataset, v); else if (k in n && k !== 'list') n[k] = v; else n.setAttribute(k, v); } for (const c of kids.flat()) if (c !== null && c !== undefined) n.append(c); return n; };
const store = { get: (k, d) => { try { return JSON.parse(localStorage.getItem('opsis.' + k) ?? localStorage.getItem('revelix.' + k)) ?? d; } catch { return d; } }, set: (k, v) => { try { localStorage.setItem('opsis.' + k, JSON.stringify(v)); } catch { /* storage unavailable */ } } };
const human = (n) => (n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KiB` : n < 1 << 30 ? `${(n / (1 << 20)).toFixed(1)} MiB` : `${(n / (1 << 30)).toFixed(2)} GiB`);

// --- Server access ----------------------------------------------------------
let token = location.hash.slice(1);
if (token) { sessionStorage.setItem('opsis.token', token); history.replaceState(null, '', location.pathname + location.search); } else token = sessionStorage.getItem('opsis.token') ?? '';
const H = () => ({ 'x-opsis-token': token });
async function api(path, params = {}, o = {}) {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== ''));
  const r = await fetch(`/api/${path}?${q}`, { headers: H(), signal: o.signal });
  const j = await r.json();
  if (!r.ok) throw new Error(j.error ?? `Error ${r.status}`);
  return j;
}
async function call(name, args, o = {}) {
  const r = await fetch('/api/call', { method: 'POST', headers: { ...H(), 'content-type': 'application/json' }, body: JSON.stringify({ name, args }), signal: o.signal });
  if (!r.ok) throw new Error((await r.json()).error);
  const rd = r.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = '', out;
  for (;;) {
    const { value, done } = await rd.read();
    if (value) buf += value;
    for (let i; (i = buf.indexOf('\n')) >= 0;) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); if (m.type === 'progress') o.progress?.(m); else if (m.type === 'error') throw Object.assign(new Error(m.message), { policy: m.policy }); else out = m; }
    if (done) break;
  }
  return out;
}
function toast(msg, bad = false) { const d = el('div', { class: bad ? 'bad' : '' }, msg); $('#toast').append(d); setTimeout(() => d.remove(), bad ? 9000 : 4000); }
const guard = (f) => async (...a) => { try { return await f(...a); } catch (e) { if (e.name !== 'AbortError') toast(e.message, true); } };
let jobs = 0;
async function busy(label, f) {
  const ac = new AbortController(), box = $('#st-prog'), bar = $('#st-bar'), msg = $('#st-msg');
  jobs++; box.hidden = false; bar.removeAttribute('value'); msg.textContent = label;
  $('#st-stop').onclick = () => ac.abort();
  try { return await f(ac.signal, (p) => { bar.max = p.total || 1; bar.value = p.done; msg.textContent = `${label} ${p.done}/${p.total} ${String(p.message).slice(0, 50)}`; }); } finally { if (--jobs === 0) box.hidden = true; }
}

// --- Virtual list -----------------------------------------------------------
class VList {
  constructor(root, { row = 20, render, pick, cls = '' }) {
    this.root = root; this.rowH = row; this.render = render; this.pick = pick; this.cls = cls; this.n = 0; this.sel = -1; this.pool = new Map();
    root.style.setProperty('--row', row + 'px');
    this.sz = el('div', { class: 'sz' }); root.replaceChildren(this.sz);
    root.onscroll = () => this.draw();
    root.onkeydown = (e) => { const d = { ArrowDown: 1, ArrowUp: -1, PageDown: 20, PageUp: -20 }[e.key]; if (d) { e.preventDefault(); this.select(Math.max(0, Math.min(this.n - 1, this.sel + d)), false); } else if (e.key === 'Enter' && this.sel >= 0) this.pick?.(this.sel, e); else if (e.key === 'Home') this.select(0, false); else if (e.key === 'End') this.select(this.n - 1, false); };
    this.ro = new ResizeObserver(() => this.draw()); this.ro.observe(root);
  }
  set(n, keep = false) { this.n = n; this.max = 12_000_000; this.sc = Math.min(this.max, n * this.rowH); this.sz.style.height = this.sc + 'px'; for (const r of this.pool.values()) r.remove(); this.pool.clear(); if (!keep) { this.root.scrollTop = 0; this.sel = -1; } this.draw(); }
  get ratio() { return this.n * this.rowH > this.max ? (this.n * this.rowH - this.root.clientHeight) / (this.max - this.root.clientHeight) : 1; }
  draw() {
    const top = this.root.scrollTop * this.ratio, h = this.root.clientHeight, a = Math.max(0, Math.floor(top / this.rowH) - 6), b = Math.min(this.n, Math.ceil((top + h) / this.rowH) + 6);
    for (const [i, r] of this.pool) if (i < a || i >= b) { r.remove(); this.pool.delete(i); }
    const off = this.root.scrollTop - top;
    for (let i = a; i < b; i++) {
      let r = this.pool.get(i);
      if (!r) { r = el('div', { class: 'r ' + this.cls }); this.render(i, r); r.onclick = (e) => { this.select(i, false, true); this.pick?.(i, e); }; this.pool.set(i, r); this.sz.append(r); }
      r.style.transform = `translateY(${i * this.rowH + off}px)`;
      r.classList.toggle('sel', i === this.sel);
    }
  }
  select(i, center = true, quiet = false) { this.sel = i; if (!quiet && i >= 0) { const y = i * this.rowH, t = this.root.scrollTop * this.ratio, h = this.root.clientHeight; if (y < t || y + this.rowH > t + h) this.root.scrollTop = (center ? y - h / 2 : y < t ? y : y + this.rowH - h) / this.ratio; } this.draw(); this.onselect?.(i); }
}

// --- State ------------------------------------------------------------------
const S = { tools: [], groups: {}, targets: [], cur: null, info: null, funcs: null, byName: new Map(), byAddr: new Map(), tab: null, at: null, hist: [], hpos: -1, marks: {} };
const isNative = () => S.info?.views?.native;
const TABS_NATIVE = [['over', 'Overview'], ['c', 'Pseudo-C'], ['rust', 'Rust'], ['asm', 'Assembly'], ['graph', 'Graph'], ['calls', 'Calls'], ['hex', 'Bytes'], ['strings', 'Strings'], ['imports', 'Imports'], ['exports', 'Exports'], ['sections', 'Sections'], ['hard', 'Protections'], ['t:triage', 'Triage'], ['t:crypto', 'Cryptography'], ['t:classes', 'Classes'], ['t:symbols', 'Symbols'], ['t:rust_info', 'Rust info'], ['t:go', 'Go info']];

async function boot() {
  try { const h = await api('hello'); S.tools = h.tools; S.groups = h.groups; S.policy = h.policy; $('#st-right').textContent = `Opsis ${h.version} · ${h.tools.length} tools`; } catch (e) { $('#view').replaceChildren(el('div', { class: 'home' }, el('h1', {}, 'Access denied'), el('p', {}, e.message))); return; }
  await refreshTargets();
  const q = new URLSearchParams(location.search);
  if (q.get('t') && S.targets.some((x) => x.id === q.get('t'))) S.cur = q.get('t');
  if (!S.cur) { home(); return; }
  await openTarget(S.cur, q.get('v'), q.get('at'));
}
async function refreshTargets() {
  const t = await api('targets');
  S.targets = t.list; S.known = t.known; S.cur = t.list.some((x) => x.id === S.cur) ? S.cur : t.current ?? null;
  $('#targets').replaceChildren(...t.list.map((x) => el('div', { class: 't' + (x.id === S.cur ? ' on' : ''), role: 'tab', tabIndex: 0, title: `${x.path}\n${x.desc}`, onclick: guard(() => openTarget(x.id)), onkeydown: (e) => { if (e.key === 'Enter') openTarget(x.id); } }, el('span', {}, x.name), el('small', {}, x.type), el('button', { class: 'x', title: 'Close', 'aria-label': `Close ${x.name}`, onclick: guard(async (e) => { e.stopPropagation(); await api('close', { target: x.id }); S.cur = null; await refreshTargets(); if (S.cur) openTarget(S.cur); else home(); }) }, '×'))));
}
function home() {
  S.info = null; S.funcs = null; S.tab = null;
  $('#tabs').replaceChildren(); $('#right').replaceChildren(); $('#main').classList.add('no-right'); setList(null);
  const drop = el('div', { class: 'drop' }, 'Drop a file here, or ', el('button', { class: 'link', onclick: openDialog }, 'browse the disk'), '.');
  const site = el('input', { type: 'text', placeholder: 'https://example.com, or the address of a file to download', spellcheck: false, autocomplete: 'off', 'aria-label': 'Web address' });
  const web = el('form', { class: 'addr', onsubmit: guard(async (e) => { e.preventDefault(); const u = site.value.trim(); if (u) await openPath(/^https?:\/\//i.test(u) ? u : `https://${u}`); }) }, site, el('button', { type: 'submit' }, 'Analyse'));
  const cards = (l, f) => el('div', { class: 'cards' }, l.map(f));
  $('#view').replaceChildren(el('div', { class: 'home' }, el('h1', {}, 'Opsis'), el('p', {}, 'Local reverse engineering: native binaries (180 processors), Rust, .NET, Java, Android, Python, WebAssembly, JavaScript, firmware, websites, network captures, documents and archives.'), el('p', {}, el('small', {}, 'Created by NeoZ · free and open source (MIT)')), drop, web, S.known?.length ? el('h3', {}, 'Recent') : null, S.known?.length ? cards(S.known.filter((k) => !k.path.includes('!')).slice(0, 18), (k) => el('button', { class: 'card', title: k.path, onclick: guard(() => openPath(k.path)) }, k.name, el('small', {}, `${k.type} · ${human(k.size)} · ${k.path}`))) : null, el('h3', {}, 'Tools'), cards(Object.entries(S.groups).filter(([g]) => S.tools.some((t) => t.group === g)), ([g, n]) => el('button', { class: 'card', onclick: () => toolsView(g) }, n, el('small', {}, S.tools.filter((t) => t.group === g).map((t) => t.name).join(', '))))));
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); }; drop.ondragleave = () => drop.classList.remove('over');
}
document.addEventListener('dragover', (e) => e.preventDefault());
document.addEventListener('drop', guard(async (e) => {
  e.preventDefault();
  for (const f of e.dataTransfer?.files ?? []) await busy(`uploading ${f.name}`, async (signal) => { const r = await fetch(`/api/upload?name=${encodeURIComponent(f.name)}`, { method: 'POST', headers: H(), body: f, signal }); const j = await r.json(); if (!r.ok) throw new Error(j.error); await refreshTargets(); await openTarget(j.id); });
}));
const openPath = (path, extra = {}) => busy('opening', async () => { const i = await api('open', { path, ...extra }); S.cur = i.id; await refreshTargets(); await openTarget(i.id); });

async function openTarget(id, tab, at) {
  S.cur = id; S.funcs = null; S.at = null; S.byName.clear(); S.byAddr.clear();
  await refreshTargets();
  S.info = await busy('reading', () => api('info', { target: id }));
  $('#right').replaceChildren();
  const v = S.info.views, extra = v.tabs ?? [];
  $('#main').classList.toggle('no-right', !v.native);
  S.tabs = v.native ? TABS_NATIVE.filter(([k]) => (k !== 't:rust_info' || v.rust) && (k !== 't:go' || v.go)).map(([k, l]) => [k, v.kind !== 'native' && (k === 'over' || k === 'strings') ? `${l} (native)` : l]) : [];
  S.tabsX = extra;
  drawTabs();
  if (v.kind === 'native') { if (at) S.at = at; if (tab === 'tools') toolsView(); else show(tab && TABS_NATIVE.some(([k]) => k === tab) ? tab : 'over'); void loadFuncs(id); } else { setList(null); show('x0'); if (v.tree) void loadTree(id, v.tree); }
}
function drawTabs() {
  // The raw strings of the file get a distinct name when the format already has its own “Strings” tab.
  const raw = (S.tabsX ?? []).some((t) => t.label === 'Strings') ? 'Raw strings' : 'Strings';
  const items = [...(S.tabsX ?? []).map((t, i) => [`x${i}`, t.label]), ...(S.tabs ?? []), ...(!isNative() && S.info ? [['item', S.item ? S.item.label : null], ['alt', S.item?.alt ? S.item.alt.label : null], ['hex', 'Bytes'], ['sx', raw]] : []), ['ev', 'Evidence']].filter(([, l]) => l);
  $('#tabs').replaceChildren(...items.map(([k, l]) => el('button', { role: 'tab', 'aria-selected': String(S.tab === k), onclick: () => show(k) }, l)));
}

// --- Left list --------------------------------------------------------------
let left, leftItems = [], leftAll = [], leftMode = null;
function setList(mode, all = [], info = '') {
  leftMode = mode; leftAll = all;
  $('#main').classList.toggle('no-left', !mode);
  if (!mode) { $('#list-info').textContent = ''; return; }
  $('#sort').replaceChildren(...mode.sorts.map(([k, l]) => el('option', { value: k }, l)));
  left = new VList($('#list'), { row: 21, render: (i, r) => mode.render(leftItems[i], r), pick: (i, e) => mode.pick(leftItems[i], e) });
  $('#list-info').textContent = info;
  applyFilter();
}
function applyFilter() {
  if (!leftMode) return;
  const q = $('#filter').value.trim(), m = q.match(/^\/(.+)\/$/);
  let f = () => true;
  if (m) { try { const re = new RegExp(m[1], 'i'); f = (x) => re.test(leftMode.text(x)); } catch { /* incomplete regex */ } } else if (q) { const w = q.toLowerCase().split(/\s+/); f = (x) => { const t = leftMode.text(x).toLowerCase(); return w.every((k) => t.includes(k)); }; }
  leftItems = leftAll.filter(f);
  const s = leftMode.sorts.find(([k]) => k === $('#sort').value);
  if (s?.[2]) leftItems = leftItems.slice().sort(s[2]);
  left.set(leftItems.length);
  $('#list-info').textContent = `${leftItems.length === leftAll.length ? '' : `${leftItems.length} / `}${leftAll.length} ${leftMode.what}${leftMode.foot ? ` · ${leftMode.foot}` : ''}`;
}
let ft; $('#filter').oninput = () => { clearTimeout(ft); ft = setTimeout(applyFilter, 70); };
$('#filter').onkeydown = (e) => { if (e.key === 'ArrowDown') { $('#list').focus(); left?.select(0); } };
$('#sort').onchange = applyFilter;

async function loadFuncs(id) {
  setList({ sorts: [['a', 'address']], text: () => '', render: () => {}, pick: () => {}, what: '' }, []);
  $('#list').replaceChildren(el('div', { class: 'load' }, 'Analyzing the code…'));
  let d;
  try { d = await busy('code analysis', (signal) => api('functions', { target: id }, { signal })); } catch (e) { $('#list').replaceChildren(el('div', { class: 'empty' }, e.message)); return; }
  if (S.cur !== id) return;
  S.funcs = d;
  for (const f of d.list) { S.byAddr.set(f[0], f); if (f[3] & 2) { if (!S.byName.has(f[1])) S.byName.set(f[1], f[0]); } else S.byName.set(f[1], f[0]); }
  const by = (k, dsc) => (a, b) => (a[k] < b[k] ? -1 : a[k] > b[k] ? 1 : 0) * (dsc ? -1 : 1);
  setList({
    what: 'functions', foot: `${d.coverage.toFixed(0)}% of the code${d.rust ? ` · Rust${d.rust.rustc ? ' ' + d.rust.rustc : ''}` : ''}`,
    sorts: [['a', 'address', null], ['n', 'name', by(1)], ['s', 'size', by(2, true)], ['b', 'blocks', by(4, true)], ...(d.rust ? [['o', 'origin', (a, b) => (a[5] || 9) - (b[5] || 9)]] : [])],
    text: (f) => f[1] + ' ' + f[0],
    render: (f, r) => { r.classList.toggle('imp', !!(f[3] & 1)); r.classList.toggle('nam', !!(f[3] & 2)); if (f[5]) r.classList.add('o' + f[5]); r.title = `${f[1]}\n${f[0]} · ${f[2]} bytes · ${f[4]} blocks`; r.append(el('span', { class: 'a' }, f[0].replace(/^0x/, '')), el('span', { class: 'n' }, f[1]), el('span', { class: 's' }, f[2])); },
    pick: (f) => go(f[0]),
  }, d.list);
  if (d.warnings?.length) toast(d.warnings.join(' ; '));
  if (S.at) { const k = leftItems.findIndex((x) => x[0] === S.at); if (k >= 0) left.select(k); }
}
async function loadTree(id, t) {
  const r = await busy('listing', (signal, progress) => call(t.tool, { target: id, ...t.args, limit: 200000 }, { signal, progress })).catch((e) => { toast(e.message, true); return null; });
  if (!r || S.cur !== id) return;
  const d = Array.isArray(r.data) ? r.data : r.data?.tables ?? r.data?.list ?? [];
  if (!d.length) return;
  const label = (x) => (typeof x === 'string' ? x : t.tool === 'hermes' ? `${x.name || '(anonymous)'} #${x.id}` : String(x[t.field] ?? x.name ?? x.id ?? ''));
  const value = (x) => (typeof x === 'string' ? x : String(x[t.field] ?? x.name ?? x.id ?? ''));
  setList({
    what: 'elements', sorts: [['o', 'order', null], ['n', 'name', (a, b) => label(a).localeCompare(label(b))], ['s', 'size', (a, b) => (b.size ?? b.bytes ?? 0) - (a.size ?? a.bytes ?? 0)]], text: label,
    render: (x, r) => { r.classList.add('nam'); r.title = label(x); r.append(el('span', { class: 'n' }, label(x)), el('span', { class: 's' }, x.size ?? x.bytes ?? '')); },
    pick: guard(async (x, e) => {
      const v = value(x);
      if (t.tool === 'unpack' && (e?.detail === 2 || e?.key === 'Enter')) { const o = await call('unpack', { target: id, action: 'open', path: v }); const m = o.text.match(/^id: (t\d+)/m); await refreshTargets(); if (m) await openTarget(m[1]); return; }
      if (t.tool === 'unpack' && /\/$/.test(v)) return;
      S.item = { label: label(x).split(/[./\\]/).filter(Boolean).pop()?.slice(0, 40) || v, tool: t.tool, args: { ...t.open, [t.param]: t.list ? [v] : v }, lang: t.lang, path: v, alt: S.info?.views?.alt ? { ...S.info.views.alt, value: v } : null };
      show('item');
    }),
    foot: t.tool === 'unpack' ? 'double-click: open' : '',
  }, d);
}

// --- Views ------------------------------------------------------------------
let seq = 0;
async function show(tab, o = {}) {
  S.tab = tab; drawTabs();
  const my = ++seq, view = $('#view');
  view.replaceChildren(el('div', { class: 'load' }, 'Loading…'));
  if (!o.quiet) pushHist();
  try {
    const node = await render(tab);
    if (my !== seq) return;
    view.replaceChildren(...[node].flat());
  } catch (e) { if (my === seq && e.name !== 'AbortError') view.replaceChildren(el('div', { class: 'home' }, el('p', {}, e.message))); }
}
const T = () => ({ target: S.cur });
async function render(tab) {
  if (tab === 'ev') return evidenceView();
  if (tab.startsWith('t:')) { const n = tab.slice(2); return resultView(await busy(n, (signal, progress) => call(n, { ...T(), ...(n === 'classes' ? { limit: 20000 } : {}) }, { signal, progress })), '', TABS_NATIVE.find(([k]) => k === tab)?.[1] ?? n); }
  if (tab[0] === 'x' && S.tabsX?.[Number(tab.slice(1))]) { const t = S.tabsX[Number(tab.slice(1))]; return resultView(await busy(t.label, (signal, progress) => call(t.tool, { ...T(), ...t.args }, { signal, progress })), t.lang, t.label); }
  if (tab === 'alt') { const q = S.item.alt; return resultView(await busy(q.label, (signal, progress) => call(q.tool, { ...T(), ...q.args, [q.param]: [q.value] }, { signal, progress })), q.lang, S.item.path); }
  if (tab === 'item') { const t = S.item; return resultView(await busy(t.label, (signal, progress) => call(t.tool, { ...T(), ...t.args }, { signal, progress })), t.lang || langOf(t.path), t.path, t.tool === 'unpack' ? [el('button', { onclick: guard(async () => { const o = await call('unpack', { ...T(), action: 'open', path: t.path }); const m = o.text.match(/^id: (t\d+)/m); await refreshTargets(); if (m) await openTarget(m[1]); }) }, 'Open as a target')] : []); }
  if (tab === 'sx') return resultView(await call('strings', { ...T(), limit: 5000 }), '', 'Strings');
  if (tab === 'hex') return hexView();
  if (tab === 'over') { const r = await call('inspect', T()), h = S.info; return el('div', { class: 'scroll' }, kv({ name: h.name, type: h.type, size: h.size, sha256: h.sha256, ...(r.data && typeof r.data === 'object' ? r.data : {}) })); }
  if (tab === 'hard') { const r = await call('hardening', T()); return el('div', { class: 'scroll' }, kv(r.data)); }
  if (['imports', 'exports', 'sections'].includes(tab)) { const r = await api('table', { ...T(), what: tab }); return table(r.cols, r.rows); }
  if (tab === 'strings') { const r = await busy('strings', () => api('strings', T())); return table(['address', 'text', 'encoding'], r.list, { widths: [140, 900, 80], note: r.total > r.list.length ? `${r.list.length} of ${r.total}` : '' }); }
  if (!S.at) { const e = S.funcs?.entry || S.info?.entry; if (e) S.at = e; else return el('div', { class: 'home' }, el('p', {}, 'Choose a function in the list.')); }
  if (tab === 'c') return cView();
  if (tab === 'rust') return rustView();
  if (tab === 'asm') return asmView();
  if (tab === 'graph') return graphView();
  if (tab === 'calls') return callsView();
  return el('div', { class: 'empty' }, 'Unknown view');
}
const bar = (...k) => el('div', { class: 'bar' }, ...k);
const copyBtn = (f) => el('button', { title: 'Copy to the clipboard', onclick: guard(async () => { await navigator.clipboard.writeText(f()); toast('Copied'); }) }, 'Copy');
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const saveBtn = (f, name) => el('button', { title: 'Save', onclick: () => { const a = el('a', { href: URL.createObjectURL(new Blob([f()], { type: 'text/plain' })), download: name }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); } }, 'Save');

// Our snake_case keys are shown with spaces; keys that come from the file (CGO_ENABLED, DefaultGODEBUG…) stay exact
const keyLabel = (k) => (/^[a-z0-9_]+$/.test(k) ? k.replace(/_/g, ' ') : k);
function kv(d) {
  if (d === null || typeof d !== 'object') return el('pre', { class: 'pre' }, String(d ?? ''));
  const cell = (v) => { if (v === null || v === undefined || v === '') return null; if (typeof v === 'boolean') return el('span', { class: 'tag ' + (v ? 'ok' : 'bad') }, v ? 'yes' : 'no'); if (Array.isArray(v)) { if (!v.length) return null; if (v.every((x) => typeof x !== 'object')) return v.join(v.some((x) => String(x).length > 24) ? '\n' : ', ');
      // List of objects of the same shape (permissions, sections…): a compact table rather than stacked cards
      const keys = v[0] && typeof v[0] === 'object' && !Array.isArray(v[0]) ? Object.keys(v[0]) : [];
      if (v.length > 1 && keys.length && keys.length <= 6 && v.every((x) => x && typeof x === 'object' && !Array.isArray(x) && Object.keys(x).length === keys.length && keys.every((k) => k in x && (x[k] === null || typeof x[k] !== 'object')))) return el('table', { class: 'mini' }, el('thead', {}, el('tr', {}, ...keys.map((k) => el('th', {}, keyLabel(k))))), el('tbody', {}, ...v.slice(0, 500).map((x) => el('tr', {}, ...keys.map((k) => el('td', {}, typeof x[k] === 'boolean' ? (x[k] ? 'yes' : 'no') : linkify(String(x[k] ?? '')))))), v.length > 500 ? el('tr', {}, el('td', { colSpan: keys.length, class: 'more' }, `${v.length - 500} more rows not shown here: Copy or Save keep the whole text result`)) : null)); return el('div', {}, v.slice(0, 300).map((x) => (typeof x === 'object' ? kv(x) : el('div', {}, String(x)))), v.length > 300 ? el('div', { class: 'more' }, `${v.length - 300} more items not shown here: Copy or Save keep the whole text result`) : null); } if (typeof v === 'object') return kv(v); return linkify(String(v)); };
  return el('table', { class: 'kv' }, el('tbody', {}, Object.entries(d).map(([k, v]) => { const c = cell(v); return c === null ? null : el('tr', {}, el('th', {}, keyLabel(k)), el('td', {}, c)); })));
}
function linkify(s) { if (!isNative() || !/^0x[0-9a-f]+$/i.test(s)) return s; return el('span', { class: 'lk fu', onclick: guard(() => goAny(s)) }, s); }

/** Displays the result of a tool: code, table, card or text. */
function resultView(r, lang = '', title = '', extra = []) {
  const out = [], notes = [...(r.limits ?? [])];
  if (r.image) out.push(el('div', { class: 'scroll' }, el('img', { src: `data:${r.image.mime};base64,${r.image.data}`, alt: title })));
  const head = bar(title ? el('span', { class: 'title' }, title) : null, r.evidence ? el('span', { class: 'tag' }, r.evidence) : null, r.ms > 100 ? el('span', { class: 'tag' }, `${r.ms} ms`) : null, el('span', { class: 'sp' }), ...extra, copyBtn(() => r.body ?? r.text ?? ''), saveBtn(() => r.body ?? r.text ?? '', `${(title || 'result').replace(/[^\w.-]+/g, '_').slice(0, 60)}.${{ java: 'java', cs: 'cs', py: 'py', js: 'js', c: 'c', rust: 'rs', xml: 'xml' }[lang] ?? 'txt'}`));
  out.unshift(head);
  const d = r.data;
  if (r.body !== undefined && r.body !== null) out.push(new Code(r.body, { lang }).root);
  else if (Array.isArray(d) && d.length > 1 && d.every((x) => x && typeof x === 'object' && !Array.isArray(x))) {
    const cols = [...new Set(d.flatMap((x) => Object.keys(x)))];
    // List of the content of an archive (APK, ZIP, firmware…): a double-click opens the entry as a new target.
    const fc = isNative() ? -1 : cols.findIndex((c) => /^(file|path|entry)$/.test(c)), id = S.cur;
    const open = fc < 0 ? undefined : guard(async (row) => { const p = String(row[fc] ?? ''); if (!p || /\/$/.test(p)) return; const o = await busy('opening', () => call('unpack', { target: id, action: 'open', path: p })); const m = String(o.text ?? '').match(/^id: (t\d+)/m) ?? [null, o.data?.id]; await refreshTargets(); if (m[1]) await openTarget(m[1]); });
    out.push(table(cols, d.map((x) => cols.map((c) => flat(x[c]))), { bare: true, open }));
    if (open) notes.push('double-click on a file: open it');
  }
  else if (Array.isArray(d) && d.length > 1 && d.every((x) => typeof x !== 'object')) out.push(table(['value'], d.map((x) => [String(x)]), { bare: true, widths: [1200] }));
  else if (d && typeof d === 'object') out.push(el('div', { class: 'scroll' }, kv(d)));
  else out.push(el('pre', { class: 'pre' }, r.text ?? String(d ?? '')));
  if (notes.length) out.push(el('div', { class: 'pane-foot' }, notes.join(' · ')));
  return out;
}
const flat = (v) => (v === null || v === undefined ? '' : typeof v === 'object' ? (Array.isArray(v) ? v.map(flat).join(', ') : JSON.stringify(v)) : typeof v === 'boolean' ? (v ? 'yes' : '') : String(v));

function table(cols, rows, o = {}) {
  let data = rows, srt = -1, dir = 1;
  const guess = cols.map((c, i) => { let m = c.length; for (let k = 0; k < Math.min(rows.length, 200); k++) m = Math.max(m, String(rows[k][i] ?? '').length); return Math.min(620, Math.max(70, m * 8 + 16)); });
  const widths = o.widths ?? guess, hd = el('div', { class: 'hd' }), body = el('div', { class: 'vlist', tabIndex: 0 }), info = el('span', {});
  const q = el('input', { type: 'search', placeholder: 'Filter', oninput: () => { clearTimeout(q.t); q.t = setTimeout(run, 80); } });
  const list = new VList(body, { row: 21, render: (i, r) => { const row = data[i]; row.forEach((v, k) => { const s = flat(v), d = el('div', { title: s }, /^0x[0-9a-f]+$/i.test(s) && isNative() ? linkify(s) : s); d.style.width = widths[k] + 'px'; r.append(d); }); r.style.minWidth = widths.reduce((a, b) => a + b, 20) + 'px'; if (o.open) { r.classList.add('open'); r.ondblclick = () => o.open(data[i]); } } });
  const run = () => { const w = q.value.toLowerCase().split(/\s+/).filter(Boolean); data = w.length ? rows.filter((r) => { const t = r.map(flat).join(' ').toLowerCase(); return w.every((k) => t.includes(k)); }) : rows; if (srt >= 0) data = data.slice().sort((a, b) => { const x = a[srt], y = b[srt], nx = Number(x), ny = Number(y); return (x !== '' && y !== '' && !Number.isNaN(nx) && !Number.isNaN(ny) ? nx - ny : String(x ?? '').localeCompare(String(y ?? ''))) * dir; }); list.set(data.length); info.textContent = `${data.length === rows.length ? '' : `${data.length} / `}${rows.length} rows${o.note ? ` · ${o.note}` : ''}`; };
  cols.forEach((c, i) => { const d = el('div', { title: 'Sort', onclick: () => { dir = srt === i ? -dir : 1; srt = i; run(); } }, c); d.style.width = widths[i] + 'px'; hd.append(d); });
  body.addEventListener('scroll', () => { hd.scrollLeft = body.scrollLeft; });
  run();
  return el('div', { class: 'grid' }, bar(q, info, el('span', { class: 'sp' }), copyBtn(() => [cols.join('\t'), ...data.map((r) => r.map(flat).join('\t'))].join('\n'))), hd, body);
}

/** Virtualized, highlighted code view, with clickable identifiers. */
class Code {
  constructor(text, o = {}) {
    this.o = o; this.lines = Array.isArray(text) ? text : text.split('\n');
    const n = this.lines.length, big = n > 4000;
    this.root = el('div', { class: 'code' + (big ? '' : ' flow'), tabIndex: 0 });
    this.root.style.setProperty('--gw', `${Math.max(o.gutter ? 15 : 4, String(n).length + 1) * 8 + 14}px`);
    this.lex = tokens(o.lang, n > 60000 ? null : this.lines);
    if (big) {
      this.sz = el('div'); this.sz.style.height = Math.min(12e6, n * 20) + 'px'; this.sz.style.position = 'relative'; this.root.append(this.sz); this.pool = new Map();
      this.root.onscroll = () => this.draw(); new ResizeObserver(() => this.draw()).observe(this.root);
    } else this.root.append(...this.lines.map((_, i) => this.line(i)));
    this.root.addEventListener('click', (e) => this.click(e)); this.root.addEventListener('dblclick', (e) => this.follow(e));
  }
  line(i) {
    const d = el('div', { class: 'ln' }); d.dataset.i = i;
    const g = this.o.gutter?.[i];
    d.append(el('span', { class: 'g' + (g ? ' lk' : ''), title: g ?? '' }, this.o.gutter ? g ?? '' : String(i + 1)));
    const c = el('span');
    for (const [t, k] of this.lex(i, String(this.lines[i]))) { if (!k) { c.append(t); continue; } const s = el('span', { class: k === 'id' ? (this.o.links?.has(t) ? 'fu lk' : '') : k }, t); if (k === 'id' || k === 'fu' || k === 'ty') s.dataset.id = t; if (this.word && t === this.word) s.classList.add('same'); c.append(s); }
    d.append(c);
    if (this.hit === i) d.classList.add('hit');
    return d;
  }
  get ratio() { const h = this.lines.length * 20; return h > 12e6 ? (h - this.root.clientHeight) / (12e6 - this.root.clientHeight) : 1; }
  draw() {
    const st = this.root.scrollTop, top = st * this.ratio, a = Math.max(0, Math.floor(top / 20) - 20), b = Math.min(this.lines.length, Math.ceil((top + this.root.clientHeight) / 20) + 20);
    for (const [i, r] of this.pool) if (i < a || i >= b) { r.remove(); this.pool.delete(i); }
    for (let i = a; i < b; i++) { let r = this.pool.get(i); if (!r) { r = this.line(i); this.pool.set(i, r); this.sz.append(r); } r.style.top = `${i * 20 + (st - top)}px`; }
  }
  click(e) {
    const g = e.target.closest?.('.g.lk'); if (g) { void goAny(g.title, 'asm'); return; }
    const w = e.target.dataset?.id;
    this.word = w; for (const s of this.root.querySelectorAll('[data-id]')) s.classList.toggle('same', s.dataset.id === w);
    const ln = e.target.closest?.('.ln'); this.root.querySelector('.ln.cur')?.classList.remove('cur'); ln?.classList.add('cur');
    this.cur = ln ? Number(ln.dataset.i) : undefined;
    if (w && (e.ctrlKey || e.metaKey)) this.follow(e);
    else if (w && this.o.links?.has(w)) void sidePanel(this.o.links.get(w));
  }
  follow(e) { const w = e.target.dataset?.id; if (w && this.o.links?.has(w)) void go(this.o.links.get(w)); }
  goto(i) { this.hit = i; if (this.pool) { this.root.scrollTop = Math.max(0, i * 20 - this.root.clientHeight / 2) / this.ratio; for (const r of this.pool.values()) r.remove(); this.pool.clear(); this.draw(); } else { this.root.querySelector('.ln.hit')?.classList.remove('hit'); const r = this.root.children[i]; r?.classList.add('hit'); r?.scrollIntoView({ block: 'center' }); } }
  find(q, from, dir) { const l = q.toLowerCase(), n = this.lines.length; for (let k = 1; k <= n; k++) { const i = (from + dir * k + n * 2) % n; if (String(this.lines[i]).toLowerCase().includes(l)) return i; } return -1; }
}
let curCode = null;
const linksFor = (callees = []) => { const m = new Map(callees); return { has: (w) => m.has(w) || S.byName.has(w) || /^(?:sub|FUN|F)_?[0-9a-f]{5,16}$/.test(w), get: (w) => m.get(w) ?? S.byName.get(w) ?? '0x' + w.replace(/^(?:sub|FUN|F)_?/, '') }; };
function fnBar(d, extra = []) { return bar(el('span', { class: 'title', title: d.name }, d.name), el('span', { class: 'tag' }, d.addr), ...extra, el('span', { class: 'sp' }), el('button', { title: 'Rename (N)', onclick: renameDlg }, 'Rename'), el('button', { title: 'Comment (;)', onclick: commentDlg }, 'Comment')); }
async function cView() {
  const d = await busy('decompilation', (signal) => api('c', { ...T(), at: S.at }, { signal }));
  S.at = d.addr; void sidePanel(d.addr);
  const code = (curCode = new Code(d.lines.map((l) => l[1]), { lang: 'c', gutter: d.lines.map((l) => l[0]), links: linksFor(d.callees) }));
  return [fnBar(d, [d.ms ? el('span', { class: 'tag' }, `${Math.round(d.ms)} ms`) : null, d.warnings.length ? el('span', { class: 'tag warn', title: d.warnings.join('\n') }, plural(d.warnings.length, 'note')) : null, copyBtn(() => code.lines.join('\n'))]), code.root];
}
async function rustView() {
  const d = await busy('Rust decompilation', (signal) => api('rust', { ...T(), at: S.at }, { signal }));
  S.at = d.addr; void sidePanel(d.addr);
  const code = (curCode = new Code(d.code, { lang: 'rust', links: linksFor() }));
  return [fnBar(d, [d.level ? el('span', { class: 'tag ' + ({ complete: 'ok', partial: 'warn' }[d.level] ?? 'bad') }, { complete: 'verified', partial: 'partial', fallback: 'fallback' }[d.level] ?? d.level) : null, copyBtn(() => d.code)]), code.root];
}
async function asmView() {
  const d = await api('asm', { ...T(), at: S.at });
  S.at = d.addr; void sidePanel(d.addr);
  const rows = [];
  for (const b of d.blocks) { rows.push([0, b.start]); for (const l of b.lines) rows.push([1, ...l]); if (b.succ.length) rows.push([2, '→ ' + b.succ.join(', ')]); }
  const root = el('div', { class: 'vlist asm hex', tabIndex: 0 });
  const addr = (s) => el('span', { class: 'lk', onclick: guard((e) => { e.stopPropagation(); return goAny(s, 'asm'); }) }, s);
  const list = new VList(root, { row: 20, render: (i, r) => { const x = rows[i]; if (x[0] === 0) r.append(el('span', { class: 'lbl' }, x[1] + ':')); else if (x[0] === 2) r.append(el('span', { class: 'nt' }, '    ; ' + x[1])); else { const op = el('span', { class: 'op' }); for (const p of x[3].split(/(0x[0-9a-f]{4,16})/)) op.append(/^0x/.test(p) && S.byAddr.has(p) ? addr(p) : p); r.append(el('span', { class: 'ad' }, x[1]), el('span', { class: 'by' }, x[2]), op, x[4] ? el('span', { class: 'nt' }, '; ' + x[4]) : ''); r.dataset.addr = x[1]; } }, pick: (i) => { const x = rows[i]; S.line = x[0] === 1 ? x[1] : x[0] === 0 ? x[1] : S.line; } });
  list.set(rows.length);
  if (S.focus) { const k = rows.findIndex((x) => x[0] < 2 && x[1] === S.focus); if (k >= 0) requestAnimationFrame(() => list.select(k)); S.focus = null; }
  return [fnBar(d, [el('span', { class: 'tag' }, `${d.blocks.length} blocks`), d.unresolved?.length ? el('span', { class: 'tag warn' }, plural(d.unresolved.length, 'unresolved jump')) : null, copyBtn(() => rows.map((x) => (x[0] === 0 ? x[1] + ':' : x[0] === 2 ? '    ; ' + x[1] : `${x[1]}  ${x[3]}${x[4] ? '   ; ' + x[4] : ''}`)).join('\n'))]), root];
}
function drawGraph(nodes, edges, root, pickNode, lr = false) {
  const NS = 'http://www.w3.org/2000/svg', s = (t, a = {}, ...k) => { const n = document.createElementNS(NS, t); for (const [q, v] of Object.entries(a)) n.setAttribute(q, v); n.append(...k); return n; };
  const L = layout(nodes, edges, root, lr);
  const g = s('g'), svg = s('svg', {}, s('defs', {}, s('marker', { id: 'ar', viewBox: '0 0 8 8', refX: 7, refY: 4, markerWidth: 7, markerHeight: 7, orient: 'auto' }, s('path', { d: 'M0 0 8 4 0 8z', fill: 'currentColor' }))), g);
  for (const e of L.edges) { const p = s('path', { d: e.d, 'marker-end': 'url(#ar)', class: 'e ' + (e.back ? 'bk' : e.cls ?? '') }); g.append(p); }
  for (const n of L.nodes) { const b = s('g', { class: 'nd' + (n.id === root ? ' on' : ''), transform: `translate(${n.x - n.w / 2},${n.y})` }, s('rect', { class: 'n', width: n.w, height: n.h, rx: 6 })); n.lines.forEach((t, i) => b.append(s('text', { x: 8, y: 16 + i * 15, class: i === 0 ? 'h' : n.mut ? 'm' : '' }, t))); b.addEventListener('dblclick', () => pickNode(n)); g.append(b); }
  const box = el('div', { class: 'graph' }, svg);
  let k = 1, x = 20, y = 20;
  const apply = () => g.setAttribute('transform', `translate(${x},${y}) scale(${k})`);
  const fit = () => { const w = box.clientWidth, h = box.clientHeight; if (!w) return; k = Math.min(1, (w - 30) / L.w, (h - 30) / L.h); const r = L.nodes.find((n) => n.id === root) ?? L.nodes[0]; if (k < 0.45) { k = 0.75; x = lr ? 20 : w / 2 - r.x * k; y = lr ? h / 2 - (r.y + r.h / 2) * k : 15 - r.y * k + 10; } else { x = (w - L.w * k) / 2; y = (h - L.h * k) / 2; } apply(); };
  box.addEventListener('wheel', (e) => { e.preventDefault(); const r = box.getBoundingClientRect(), f = Math.exp(-e.deltaY / 600), mx = e.clientX - r.left, my = e.clientY - r.top, nk = Math.min(3, Math.max(0.05, k * f)); x = mx - ((mx - x) * nk) / k; y = my - ((my - y) * nk) / k; k = nk; apply(); }, { passive: false });
  let d = null; box.onpointerdown = (e) => { if (e.target.closest('button')) return; d = [e.clientX - x, e.clientY - y]; box.setPointerCapture(e.pointerId); box.classList.add('drag'); }; box.onpointermove = (e) => { if (d) { x = e.clientX - d[0]; y = e.clientY - d[1]; apply(); } }; box.onpointerup = () => { d = null; box.classList.remove('drag'); };
  box.append(el('div', { class: 'ctl' }, el('button', { onclick: () => { k *= 1.25; apply(); } }, '+'), el('button', { onclick: () => { k /= 1.25; apply(); } }, '−'), el('button', { onclick: fit }, 'Fit')));
  requestAnimationFrame(fit);
  return box;
}
async function graphView() {
  const d = await api('asm', { ...T(), at: S.at });
  S.at = d.addr; void sidePanel(d.addr);
  const compact = d.blocks.length > 180, cut = (t) => (t.length > 64 ? t.slice(0, 63) + '…' : t);
  const nodes = d.blocks.map((b) => { const lines = compact ? [`${b.start} (${b.lines.length})`] : [b.start, ...b.lines.slice(0, 40).map((l) => cut(l[2].replace(/\s+/g, ' ') + (l[3] ? ` ; ${l[3]}` : ''))), ...(b.lines.length > 40 ? [`… ${b.lines.length - 40} more`] : [])]; return { id: b.start, lines, w: Math.max(...lines.map((l) => l.length)) * 7.25 + 18, h: lines.length * 15 + 10 }; });
  const ids = new Set(nodes.map((n) => n.id)), edges = d.blocks.flatMap((b) => b.succ.filter((t) => ids.has(t)).map((t, i) => [b.start, t, b.succ.length === 2 ? (i === 0 ? 't' : 'f') : '']));
  return [fnBar(d, [el('span', { class: 'tag' }, `${d.blocks.length} blocks`)]), drawGraph(nodes, edges, d.addr, (n) => goAny(n.id, 'asm'))];
}
async function callsView() {
  const dir = S.callDir ?? 'callees', depth = S.callDepth ?? 2, d = await api('callgraph', { ...T(), at: S.at, dir, depth });
  void sidePanel(d.root);
  const cut = (t) => (t.length > 48 ? t.slice(0, 22) + '…' + t.slice(-24) : t);
  const nodes = d.nodes.map((n) => { const lines = [cut(n.name), n.id]; return { id: n.id, lines, mut: true, w: Math.max(...lines.map((l) => l.length)) * 7.25 + 18, h: 42 }; });
  const f = S.byAddr.get(d.root), b = fnBar({ name: f?.[1] ?? d.root, addr: d.root }, [el('select', { onchange: (e) => { S.callDir = e.target.value; show('calls', { quiet: true }); } }, [['callees', 'callees'], ['callers', 'callers']].map(([v, l]) => el('option', { value: v, selected: v === dir }, l))), el('select', { onchange: (e) => { S.callDepth = Number(e.target.value); show('calls', { quiet: true }); } }, [1, 2, 3, 4].map((n) => el('option', { value: n, selected: n === depth }, `${n} level${n > 1 ? 's' : ''}`)))]);
  return [b, ...(d.more || d.unexpanded ? [el('div', { class: 'more' }, [d.more ? `${d.more} more links not drawn` : '', d.unexpanded ? `${d.unexpanded} functions at the edge not expanded` : ''].filter(Boolean).join(', ') + ' (at most 40 links per function and 160 functions): lower the depth or open a neighbor')] : []), drawGraph(nodes, d.edges, d.root, (n) => { S.at = n.id; show('calls'); }, true)];
}
async function hexView() {
  const PAGE = 4096, pages = new Map(), nat = isNative() && S.at && !S.hexFile;
  const first = await api('hex', { ...T(), at: nat ? S.at : '0', len: PAGE });
  const va = first.va, base = va ? Number(BigInt(first.start)) : 0, end = va ? Number(BigInt(first.end)) : first.size, n = Math.ceil((end - base) / 16);
  const get = (pg) => { let p = pages.get(pg); if (!p) { p = { hex: null }; pages.set(pg, p); api('hex', { ...T(), at: va ? '0x' + (BigInt(first.start) + BigInt(pg * PAGE)).toString(16) : `file:${pg * PAGE}`, len: PAGE }).then((r) => { p.hex = r.hex; list.set(n, true); }).catch(() => { p.hex = ''; }); } return p.hex; };
  const root = el('div', { class: 'vlist hex', tabIndex: 0 });
  const list = new VList(root, { row: 20, render: (i, r) => { const off = i * 16, pg = Math.floor(off / PAGE), h = get(pg); r.append(el('span', { class: 'o' }, (BigInt(va ? first.start : 0) + BigInt(off)).toString(16).padStart(va ? 12 : 8, '0'))); if (h === null) { r.append(el('span', { class: 'z' }, '…')); return; } const s = h.slice((off - pg * PAGE) * 2, (off - pg * PAGE) * 2 + 32); let a = '', t = ''; for (let k = 0; k < 32; k += 2) { const x = s.slice(k, k + 2); a += x ? x + (k === 14 ? '  ' : ' ') : '   '; if (x) { const c = parseInt(x, 16); t += c >= 32 && c < 127 ? String.fromCharCode(c) : '·'; } } r.append(el('span', { class: 'b' }, a), el('span', { class: 't' }, t)); } });
  list.set(n);
  if (va) { const k = Math.floor((Number(BigInt(first.base)) - base) / 16); requestAnimationFrame(() => list.select(k)); }
  const inp = el('input', { placeholder: va ? 'address or name' : 'offset (0x…)', onkeydown: guard(async (e) => { if (e.key !== 'Enter') return; if (va) { const r = await api('resolve', { ...T(), q: inp.value }); S.at = r.at; show('hex'); } else list.select(Math.floor(Number(inp.value) / 16)); }) });
  return [bar(inp, el('span', { class: 'tag' }, va ? `${first.start} – ${first.end}` : human(end)), el('span', { class: 'sp' }), isNative() ? el('button', { onclick: () => { S.hexFile = !S.hexFile; show('hex', { quiet: true }); } }, va ? 'View the file' : 'View the memory') : null), root];
}
async function evidenceView() {
  const l = await api('evidence');
  return table(['id', 'tool', 'arguments', 'summary', 'date'], l.map((e) => [e.id, e.tool, e.args, e.summary.replace(/\s+/g, ' '), new Date(e.ts).toLocaleString('en')]), { widths: [150, 130, 320, 520, 150] });
}

// --- Right panel ------------------------------------------------------------
let sideSeq = 0;
async function sidePanel(at) {
  const my = ++sideSeq;
  if (S.funcs && at === S.at) { const k = leftItems.findIndex((x) => x[0] === at); if (k >= 0 && left && left.sel !== k) left.select(k); }
  let d; try { d = await api('xrefs', { ...T(), at }); } catch { return; }
  if (my !== sideSeq) return;
  const sec = (title, l, render, pick, total = l.length) => { const v = el('div', { class: 'vlist', tabIndex: 0 }); const s = el('div', { class: 'sec' }, el('h3', {}, `${title} (${total > l.length ? `first ${l.length} of ${total}` : l.length})`), l.length ? v : el('div', { class: 'empty' }, 'none')); if (l.length) { const vl = new VList(v, { row: 21, render: (i, r) => render(l[i], r), pick: (i) => pick(l[i]) }); requestAnimationFrame(() => vl.set(l.length)); } return s; };
  $('#right').replaceChildren(el('div', { class: 'pane-head' }, el('b', { title: d.name }, d.name || d.at)), sec('Used by', d.to, (x, r) => { r.classList.add('nam'); r.title = `${x.kind} at ${x.at}`; r.append(el('span', { class: 'n' }, x.fn || x.at), el('span', { class: 's' }, x.kind)); }, (x) => goAny(x.at), d.toTotal), sec('Uses', d.from, (x, r) => { if (x.code) r.classList.add('nam'); r.title = `${x.kind} at ${x.at} to ${x.to}`; r.append(el('span', { class: 'n' }, x.name || x.to), el('span', { class: 's' }, x.kind)); }, (x) => (x.code ? go(x.to) : goAny(x.to, 'hex')), d.fromTotal));
}

// --- Navigation -------------------------------------------------------------
function pushHist() { const st = { cur: S.cur, tab: S.tab, at: S.at, item: S.item }; const last = S.hist[S.hpos]; if (last && last.cur === st.cur && last.tab === st.tab && last.at === st.at && last.item === st.item) return; S.hist = S.hist.slice(0, S.hpos + 1); S.hist.push(st); S.hpos = S.hist.length - 1; history.replaceState(null, '', `${location.pathname}?${new URLSearchParams(Object.entries({ t: S.cur, v: S.tab, at: S.at }).filter(([, v]) => v))}`); $('#st-left').textContent = [S.info?.name, S.at].filter(Boolean).join(' · '); }
async function move(d) { const p = S.hpos + d; if (p < 0 || p >= S.hist.length) return; S.hpos = p; const st = S.hist[p]; if (st.cur !== S.cur) await openTarget(st.cur); S.at = st.at; S.item = st.item; show(st.tab, { quiet: true }); }
function go(addr, tab) { S.at = addr; const code = ['c', 'rust', 'asm', 'graph', 'calls']; show(tab ?? (code.includes(S.tab) ? S.tab : S.funcs?.rust ? 'rust' : 'c')); }
async function goAny(q, tab) { const r = await api('resolve', { ...T(), q }); if (r.fn && r.exec && tab !== 'hex') { S.focus = r.at; S.at = r.fn; show(r.at !== r.fn || tab ? tab ?? 'asm' : ['c', 'rust', 'asm', 'graph', 'calls'].includes(S.tab) ? S.tab : 'c'); } else { S.hexFile = false; S.at = r.at; show('hex'); } }

// --- Dialog boxes -----------------------------------------------------------
const dlg = $('#dlg');
function modal(title, body, buttons, cls = '') { dlg.className = cls; dlg.replaceChildren(...(title ? [el('div', { class: 'dlg-h' }, title)] : []), ...[body].flat(), ...(buttons ? [el('div', { class: 'dlg-f' }, buttons)] : [])); if (!dlg.open) dlg.showModal(); }
dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });
function ask(title, label, value, ok) { const i = el('input', { value, spellcheck: false }); const run = guard(async () => { await ok(i.value); dlg.close(); }); i.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); run(); } }; modal(title, el('div', { class: 'dlg-b' }, el('label', {}, label), i), [el('button', { onclick: () => dlg.close() }, 'Cancel'), el('button', { class: 'primary', onclick: run }, 'OK')]); i.focus(); i.select(); }
function renameDlg() { if (!S.at) return; const f = S.byAddr.get(S.at); ask('Rename', `New name of ${S.at} (empty: remove)`, f?.[3] & 2 ? f[1] : '', async (v) => { await call('annotate', { ...T(), at: S.at, name: v }); if (f) { S.byName.delete(f[1]); f[1] = v || `sub_${S.at.slice(2)}`; S.byName.set(f[1], f[0]); f[3] = v ? f[3] | 2 : f[3] & ~2; applyFilter(); } show(S.tab, { quiet: true }); }); }
function commentDlg() { const at = S.tab === 'asm' && S.line ? S.line : S.at; if (!at) return; ask('Comment', `Comment at ${at} (empty: remove)`, '', async (v) => { await call('annotate', { ...T(), at, comment: v }); show(S.tab, { quiet: true }); }); }
function gotoDlg() { if (!isNative()) return; ask('Go to', 'Address, function name, name+0x10, file:0x400, rva:0x1000', '', async (v) => goAny(v.trim())); }
function openDialog() {
  const path = el('input', { value: store.get('dir', ''), placeholder: 'Full path of a file, or web address', spellcheck: false }), files = el('div', { class: 'files' }), lang = el('input', { placeholder: 'raw binary: ARM:LE:32:Cortex, MIPS:BE:32:default…' }), base = el('input', { placeholder: 'base, e.g. 0x08000000' });
  const extra = () => ({ lang: lang.value.trim(), base: base.value.trim() ? String(Number(base.value)) : '' });
  const pick = guard(async (p) => { await openPath(p, extra()); dlg.close(); });
  const nav = guard(async (d) => {
    const r = await api('browse', { dir: d });
    store.set('dir', r.path); path.value = r.path;
    files.replaceChildren(...(r.parent ? [el('button', { class: 'd', onclick: () => nav(r.parent) }, '↑ ..')] : r.roots.map((x) => el('button', { class: 'd', onclick: () => nav(x) }, x))), ...r.items.map((x) => el('button', { class: x.dir ? 'd' : '', onclick: () => { const p = r.path.endsWith(r.sep) ? r.path + x.name : r.path + r.sep + x.name; if (x.dir) nav(p); else pick(p); } }, x.dir ? '▸' : '·', x.name, el('span', { class: 'z' }, x.dir ? '' : human(x.size)))), ...(r.more ? [el('div', { class: 'more' }, `${r.more} more entries not shown: type the path`)] : []));
    files.scrollTop = 0;
  });
  path.onkeydown = guard(async (e) => { if (e.key !== 'Enter') return; const p = path.value.trim().replace(/^"|"$/g, ''); if (/^https?:\/\//i.test(p)) { await openPath(p); dlg.close(); return; } try { await api('browse', { dir: p }); nav(p); } catch { pick(p); } });
  modal('Open a file', el('div', { class: 'dlg-b' }, path, files, el('div', { class: 'pane-head' }, lang, base)), [el('button', { onclick: () => dlg.close() }, 'Cancel')]);
  nav(path.value).catch(() => nav(''));
  path.focus();
}
function palette() {
  const inp = el('input', { placeholder: 'Function, tool, target, action… (> tools, @ strings)', spellcheck: false }), list = el('div', { class: 'vlist' });
  const acts = [['Open a file', openDialog], ['Go to an address', gotoDlg], ['All tools', () => toolsView()], ['Home', home], ['Rename the function', renameDlg], ['Comment', commentDlg], ['Light / dark theme', theme], ...(S.tabs ?? []).map(([k, l]) => [`View: ${l}`, () => show(k)]), ...(S.tabsX ?? []).map((t, i) => [`View: ${t.label}`, () => show('x' + i)])];
  let items = [];
  const vl = new VList(list, { row: 30, render: (i, r) => { const x = items[i]; r.append(el('span', { class: 'n' }, x.label), el('span', { class: 's' }, x.kind)); }, pick: (i) => { const x = items[i]; dlg.close(); x?.run(); } });
  const run = () => {
    const q = inp.value.trim().toLowerCase(), only = q.startsWith('>'), w = q.replace(/^>/, '').split(/\s+/).filter(Boolean), ok = (t) => w.every((k) => t.toLowerCase().includes(k));
    items = [];
    if (!only) { for (const [l, f] of acts) if (ok(l)) items.push({ label: l, kind: 'action', run: f }); for (const t of S.targets) if (ok(t.name)) items.push({ label: t.name, kind: 'target', run: () => openTarget(t.id) }); if (w.length && S.funcs) { let n = 0; for (const f of S.funcs.list) { if (!ok(f[1] + ' ' + f[0])) continue; if (++n > 400) continue; items.push({ label: f[1], kind: f[0], run: () => go(f[0]) }); } if (n > 400) items.push({ label: `${n - 400} more functions match: refine the search`, kind: 'note', run: () => {} }); } if (w.length === 1 && /^(0x)?[0-9a-f]{4,16}$|^(file|rva):|\+0x/.test(w[0]) && isNative()) items.unshift({ label: `Go to ${w[0]}`, kind: 'address', run: () => goAny(w[0]) }); if (w.length && leftMode && !S.funcs) { const m = leftAll.filter((y) => ok(leftMode.text(y))); for (const x of m.slice(0, 300)) items.push({ label: leftMode.text(x), kind: 'element', run: () => leftMode.pick(x) }); if (m.length > 300) items.push({ label: `${m.length - 300} more elements match: refine the search`, kind: 'note', run: () => {} }); } }
    for (const t of S.tools) if (ok(`${t.name} ${t.title} ${t.desc}`)) items.push({ label: `${t.name} — ${t.title}`, kind: S.groups[t.group] ?? t.group, run: () => toolsView(t.group, t.name) });
    vl.set(items.length); vl.select(0);
  };
  inp.oninput = run;
  inp.onkeydown = (e) => { if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); vl.select(Math.max(0, Math.min(items.length - 1, vl.sel + (e.key === 'ArrowDown' ? 1 : -1))), false); } else if (e.key === 'Enter') { e.preventDefault(); vl.pick(vl.sel); } };
  modal('', [inp, list], null, 'pal');
  requestAnimationFrame(run); inp.focus();
}

// --- Tools page -------------------------------------------------------------
function toolsView(group, name) {
  S.tab = 'tools'; drawTabs(); seq++;
  const tl = el('div', { class: 'tl' }), tr = el('div', { class: 'tr' });
  const q = el('input', { type: 'search', placeholder: 'Find a tool', oninput: () => list() });
  const items = el('div');
  const list = () => { const w = q.value.toLowerCase().split(/\s+/).filter(Boolean); items.replaceChildren(...Object.entries(S.groups).flatMap(([g, n]) => { const l = S.tools.filter((t) => t.group === g && w.every((k) => `${t.name} ${t.title} ${t.desc}`.toLowerCase().includes(k))); return l.length ? [el('h3', { data: { g } }, n), ...l.map((t) => el('button', { title: t.desc, data: { n: t.name }, onclick: () => open(t) }, t.name))] : []; })); };
  const open = (t) => {
    for (const b of items.querySelectorAll('button')) b.classList.toggle('on', b.dataset.n === t.name);
    const fields = new Map(), form = el('div', { class: 'form' });
    for (const [k, f] of Object.entries(t.schema.properties)) {
      if (k === 'target') continue;
      const req = t.schema.required?.includes(k);
      const i = f.type === 'boolean' ? el('input', { type: 'checkbox', checked: f.default === true }) : f.enum ? el('select', {}, (req ? [] : ['']).concat(f.enum).map((v) => el('option', { value: v, selected: v === (f.default ?? '') }, v || '—'))) : el(f.type === 'array' || f.type === 'object' || k === 'define' || k === 'rules' ? 'textarea' : 'input', { value: f.default === undefined ? '' : String(f.default), spellcheck: false, placeholder: f.type === 'array' ? 'one element per line' : f.type === 'object' ? '{ JSON }' : '' });
      fields.set(k, [i, f]);
      form.append(el('label', {}, k, req ? el('b', {}, ' *') : ''), el('div', { class: 'fd' }, i, el('small', {}, f.description ?? '')));
    }
    const out = el('div', { class: 'tr' });
    const run = guard(async () => {
      const args = S.cur && t.schema.properties.target ? { target: S.cur } : {};
      for (const [k, [i, f]] of fields) { if (f.type === 'boolean') { if (i.checked !== (f.default === true)) args[k] = i.checked; continue; } const v = i.value; if (v === '' || v === String(f.default ?? '')) continue; args[k] = f.type === 'array' ? (v.trim().startsWith('[') ? JSON.parse(v) : v.split('\n').map((s) => s.trim()).filter(Boolean)) : f.type === 'object' ? JSON.parse(v) : f.type === 'integer' || f.type === 'number' ? Number(v) : v; }
      out.replaceChildren(el('div', { class: 'load' }, 'Running…'));
      try { const r = await busy(t.name, (signal, progress) => call(t.name, args, { signal, progress })); out.replaceChildren(...resultView(r, '', t.name)); void refreshTargets(); } catch (e) { out.replaceChildren(el('pre', { class: 'pre' }, e.message)); }
    });
    form.append(el('div', { class: 'act' }, el('button', { class: 'primary', onclick: run }, 'Run'), t.perm ? el('span', { class: 'tag warn' }, `permission ${t.perm}${S.policy?.[t.perm] ? '' : ' (to grant: opsis policy allow ' + t.perm + ')'}`) : null));
    form.onkeydown = (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.target.tagName === 'INPUT')) { e.preventDefault(); run(); } };
    tr.replaceChildren(bar(el('span', { class: 'title' }, `${t.name} — ${t.title}`)), el('div', { class: 'empty' }, t.desc), form, out);
  };
  list(); tl.append(q, items); tr.append(el('div', { class: 'home' }, el('p', {}, 'Choose a tool on the left.')));
  $('#view').replaceChildren(el('div', { class: 'tools' }, tl, tr));
  if (name) open(S.tools.find((t) => t.name === name)); else if (group) items.querySelector(`[data-g="${group}"]`)?.scrollIntoView();
}

// --- Search in the view, shortcuts, theme, splitters ------------------------
function findBar() {
  $('.find')?.remove();
  if (!curCode || !curCode.root.isConnected) return;
  let at = curCode.cur ?? -1;
  const inp = el('input', { placeholder: 'Search the code' }), info = el('span', {});
  const step = (d) => { if (!inp.value) return; const i = curCode.find(inp.value, at, d); if (i < 0) { info.textContent = 'none'; return; } at = i; info.textContent = `line ${i + 1}`; curCode.goto(i); };
  inp.onkeydown = (e) => { if (e.key === 'Enter') { e.preventDefault(); step(e.shiftKey ? -1 : 1); } else if (e.key === 'Escape') { e.stopPropagation(); box.remove(); } };
  const box = el('div', { class: 'find' }, inp, info, el('button', { onclick: () => step(-1) }, '↑'), el('button', { onclick: () => step(1) }, '↓'), el('button', { onclick: () => box.remove() }, '×'));
  $('#view').append(box); inp.focus();
}
function theme() { const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; document.documentElement.dataset.theme = t; store.set('theme', t); }
document.documentElement.dataset.theme = store.get('theme', matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
document.addEventListener('keydown', (e) => {
  const inField = /INPUT|TEXTAREA|SELECT/.test(e.target.tagName), c = e.ctrlKey || e.metaKey;
  if (c && e.key.toLowerCase() === 'k') { e.preventDefault(); palette(); } else if (c && e.key.toLowerCase() === 'o') { e.preventDefault(); openDialog(); } else if (c && e.key.toLowerCase() === 'f' && curCode?.root.isConnected) { e.preventDefault(); findBar(); } else if (e.altKey && e.key === 'ArrowLeft') { e.preventDefault(); move(-1); } else if (e.altKey && e.key === 'ArrowRight') { e.preventDefault(); move(1); }
  if (inField || dlg.open || c || e.altKey) return;
  const k = { g: gotoDlg, n: renameDlg, ';': commentDlg, x: () => S.at && sidePanel(S.at), Escape: () => move(-1), ' ': () => isNative() && S.at && show(S.tab === 'graph' ? 'asm' : 'graph'), Tab: () => isNative() && S.at && show(S.tab === 'c' ? 'asm' : S.tab === 'asm' && S.funcs?.rust ? 'rust' : 'c'), '/': () => $('#filter').focus() }[e.key];
  if (k) { e.preventDefault(); k(); }
});
for (const sp of document.querySelectorAll('.split')) sp.onpointerdown = (e) => { sp.setPointerCapture(e.pointerId); const L = sp.dataset.for === 'left', v = L ? '--lw' : '--rw'; sp.onpointermove = (m) => { const w = Math.max(160, Math.min(900, L ? m.clientX : innerWidth - m.clientX)); $('#main').style.setProperty(v, w + 'px'); store.set(v, w); }; sp.onpointerup = () => { sp.onpointermove = null; }; };
for (const v of ['--lw', '--rw']) { const w = store.get(v); if (w) $('#main').style.setProperty(v, w + 'px'); }
$('#btn-open').onclick = openDialog; $('#btn-palette').onclick = palette; $('#btn-tools').onclick = () => toolsView(); $('#btn-theme').onclick = theme; $('.brand').onclick = home;
// Automation (screenshots, tests): open, navigate, call a tool from the console or a DevTools driver
window.opsis = { openPath, openTarget, show, go, goAny, call, api, theme, toolsView, palette, state: S, idle: () => jobs === 0 };
window.revelix = window.opsis; // entry point of the previous name (Revelix 2.x), kept for existing automation
boot();
