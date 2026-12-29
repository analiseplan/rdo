/* RDO · Análise — app de diário de obra (PWA, offline, multi-obra) */
'use strict';
const APP_VER = '1.3.0';
const TEMPO = ['Claro', 'Ensolarado', 'Parcialmente nublado', 'Nublado', 'Garoa', 'Chuvoso', 'Tempestade'];
const COND = ['Praticável', 'Parcialmente praticável', 'Impraticável'];
const AST = ['Iniciada', 'Em andamento', 'Concluída', 'Paralisada'];
const DOW = ['Domingo', 'Segunda-feira', 'Terça-feira', 'Quarta-feira', 'Quinta-feira', 'Sexta-feira', 'Sábado'];
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const pd = s => { const [a, b, c] = s.split('-').map(Number); return new Date(a, b - 1, c) };
const iso = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
const addD = (s, n) => { const d = pd(s); d.setDate(d.getDate() + n); return iso(d) };
const dd = (a, b) => Math.round((pd(b) - pd(a)) / 864e5);
const fdl = s => s ? s.slice(8, 10) + '/' + s.slice(5, 7) + '/' + s.slice(0, 4) : '—';
const fdp = s => s ? s.slice(8, 10) + '.' + s.slice(5, 7) + '.' + s.slice(0, 4) : '';
const dow = s => s ? DOW[pd(s).getDay()] : '';
const hm = s => { const m = /^(\d{1,2}):(\d{2})$/.exec(s || ''); return m ? +m[1] * 60 + +m[2] : null };
const horas = r => { const a = hm(r.entrada), b = hm(r.saida), i = hm(r.intIni), j = hm(r.intFim); if (a == null || b == null) return '—'; let t = b - a - ((i != null && j != null && j > i) ? j - i : 0); if (t < 0) t = 0; return String(Math.floor(t / 60)).padStart(2, '0') + ':' + String(t % 60).padStart(2, '0') };
const tot = r => { const s = g => (r.mo || []).filter(x => x.g === g).reduce((a, x) => a + (+x.q || 0), 0); const p = s('p'), t = s('t'); return { p, t, mo: p + t, eq: (r.eq || []).reduce((a, x) => a + (+x.q || 0), 0) } };
const nrm = s => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/\s+/g, ' ').trim();
const clone = o => JSON.parse(JSON.stringify(o));
/* ---------- criptografia (dados da obra cifrados com AES-GCM) ---------- */
const APP_SALT = 'rdo-analise-v1';
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
async function sha256hex(t) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t))) }
async function aesKey(raw) { return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']) }
async function dec(key, buf) { const b = new Uint8Array(buf); return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, key, b.slice(12)) }
const KEYS = {}, EKEYS = {};
const b64e = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s) };
async function obraEKey(id) { if (!EKEYS[id]) { const k = A.sess && A.sess.obras[id]; if (!k) throw new Error('sem acesso à obra'); EKEYS[id] = await crypto.subtle.importKey('raw', b64d(k), 'AES-GCM', false, ['encrypt']) } return EKEYS[id] }
async function encB64(obj) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await obraEKey(A.obraId), new TextEncoder().encode(JSON.stringify(obj)))); const o = new Uint8Array(12 + ct.length); o.set(iv); o.set(ct, 12); return b64e(o) }
async function obraKey(id) { if (!KEYS[id]) { const k = A.sess && A.sess.obras[id]; if (!k) throw new Error('sem acesso à obra'); KEYS[id] = await aesKey(b64d(k)) } return KEYS[id] }
async function getEnc(u) { const r = await fetch(u, { cache: 'no-cache' }); if (!r.ok) throw new Error(r.status + ' ' + u); return dec(await obraKey(A.obraId), await r.arrayBuffer()) }
async function getEncJSON(u) { return JSON.parse(new TextDecoder().decode(await getEnc(u))) }
const IMGS = new Map();
function pack(rid, sub) { const u = base() + 'p/' + rid + '.' + sub + '.enc'; if (IMGS.has(u)) return IMGS.get(u);
  const pr = (async () => { const r = await fetch(u); if (!r.ok) throw new Error(r.status); const d = new Uint8Array(await dec(await obraKey(A.obraId), await r.arrayBuffer())); const n = new DataView(d.buffer).getUint32(0); const H = JSON.parse(new TextDecoder().decode(d.slice(4, 4 + n))); const m = {}; H.forEach(h => m[h.f] = URL.createObjectURL(new Blob([d.slice(4 + n + h.o, 4 + n + h.o + h.l)], { type: 'image/jpeg' }))); return m })();
  IMGS.set(u, pr); pr.catch(() => IMGS.delete(u)); return pr }
function loadImgs() { const L = [...document.querySelectorAll('img[data-pk]')]; const ids = [...new Set(L.map(i => i.dataset.pk))];
  ids.forEach(rid => pack(rid, 't').then(m => L.filter(i => i.dataset.pk === rid).forEach(i => { if (m[i.dataset.fn]) i.src = m[i.dataset.fn] })).catch(() => L.filter(i => i.dataset.pk === rid).forEach(i => i.alt = 'foto indisponível sem internet'))) }

let tT; function toast(m, ms = 3200) { const t = $('#toast'); t.textContent = m; t.classList.add('on'); clearTimeout(tT); tT = setTimeout(() => t.classList.remove('on'), ms) }

/* ---------- armazenamento local ---------- */
let DB = null;
function idb() { return new Promise(res => { try { const q = indexedDB.open('rdo-app', 1); q.onupgradeneeded = () => { q.result.createObjectStore('rdo'); q.result.createObjectStore('kv') }; q.onsuccess = () => res(q.result); q.onerror = () => res(null) } catch (e) { res(null) } }) }
function tx(st, mode, fn) { return new Promise(res => { if (!DB) return res(null); try { const t = DB.transaction(st, mode), s = t.objectStore(st); const r = fn(s); t.oncomplete = () => res(r && r.result !== undefined ? r.result : null); t.onerror = () => res(null) } catch (e) { res(null) } }) }
const kvGet = k => tx('kv', 'readonly', s => s.get(k));
const kvSet = (k, v) => { try { localStorage.setItem('rdo.' + k, JSON.stringify(v)) } catch (e) { } return tx('kv', 'readwrite', s => s.put(v, k)) };
function stAll(obra) { return new Promise(res => { if (!DB) return res({}); try { const o = {}, c = DB.transaction('rdo').objectStore('rdo').openCursor(); c.onsuccess = () => { const k = c.result; if (k) { if (String(k.key).startsWith(obra + ':')) o[String(k.key).slice(obra.length + 1)] = k.value; k.continue() } else res(o) }; c.onerror = () => res({}) } catch (e) { res({}) } }) }
const stPut = (id, v) => tx('rdo', 'readwrite', s => s.put(v, A.obraId + ':' + id));
const stDel = id => tx('rdo', 'readwrite', s => s.delete(A.obraId + ':' + id));

/* ---------- estado ---------- */
const A = { obras: [], obraId: null, cfg: null, hist: [], mem: {}, sel: null, view: 'home', showAll: false, sess: null, users: null, cx: { since: 0, items: {} }, byh: '' };
const base = () => 'obras/' + A.obraId + '/';
const isH = () => !!(A.sel && A.sel.startsWith('h:'));
const isX = () => !!(A.sel && A.sel.startsWith('x:'));
const isRO = () => isH() || isX();
const cur = () => isH() ? A.hist.find(h => 'h:' + h.id === A.sel) : isX() ? cxList(true).find(x => 'x:' + x.eid === A.sel) : A.mem[A.sel];
const drafts = () => Object.entries(A.mem).map(([id, r]) => ({ ...r, id })).sort((a, b) => (b.data || '').localeCompare(a.data || '') || (b.n || 0) - (a.n || 0));
const prazo = r => { const o = A.cfg.obra; if (!o.inicio || !r.data) return { P: o.P, dec: '—', rest: '—' }; const dec = dd(o.inicio, r.data) + 1; return { P: o.P, dec, rest: o.P ? o.P - dec : '—' } };
let svT; function save(now) { clearTimeout(svT); const go = () => { const r = A.mem[A.sel]; if (!r) return; r.atualizadoEm = new Date().toISOString().slice(0, 16); stPut(A.sel, r) }; if (now) go(); else svT = setTimeout(go, 400) }
function dirty() { const r = A.mem[A.sel]; if (r && (r.status === 'enviado' || r.status === 'fila')) { if (r.status === 'enviado') r.alteradoAposEnvio = true; r.status = 'rascunho'; delete r.filaEm } }

async function getJSON(u) { const r = await fetch(u, { cache: 'no-cache' }); if (!r.ok) throw new Error(r.status + ' ' + u); return r.json() }

/* ---------- caixa de entrada (RDOs enviados, visíveis para toda a equipe) ---------- */
const cxOn = () => !!(A.cfg && A.cfg.caixa);
const cxEid = id => ((A.sess ? A.sess.login : 'u').replace(/[^A-Za-z0-9]/g, '').slice(0, 30) || 'u') + '_' + id;
async function cxCall(b) {
  b.obra = A.obraId; b.tok = await sha256hex('rdo-caixa-v1:' + A.sess.obras[A.obraId]);
  const r = await fetch(A.cfg.caixa, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: JSON.stringify(b) });
  if (!r.ok) throw new Error('caixa ' + r.status); const j = await r.json(); if (!j.ok) throw new Error(j.err || 'erro na caixa'); return j }
async function cxLoad() { A.cx = (await kvGet('cx:' + A.obraId)) || { since: 0, items: {} } }
const cxSave = () => tx('kv', 'readwrite', s => s.put(A.cx, 'cx:' + A.obraId));
async function cxPut(r, body) { await cxCall({ op: 'put', eid: r.eid, blob: await encB64(body), byh: A.byh }) }
function cxList(all) {
  const mine = new Set(Object.values(A.mem).map(r => r.eid).filter(Boolean));
  return Object.entries(A.cx.items || {}).filter(([e]) => all || !mine.has(e)).map(([eid, x]) => {
    const b = x.body || {}, r = clone(b.rdo || {});
    if (b.correcao) { const h = A.hist.find(h => h.id === b.correcao.id); r.fotos = (r.fotos || []).map(p => p.img ? p : { f: h && h.fotos && h.fotos[p.orig] ? h.fotos[p.orig].f : '', leg: p.leg || '', pk: b.correcao.id }) }
    return { ...r, eid, _b: b, _mine: x.byh === A.byh, _ts: x.ts } }).sort((a, b) => (b.data || '').localeCompare(a.data || '') || (b.n || 0) - (a.n || 0)) }
async function cxFila() { let n = 0; for (const [id, r] of Object.entries(A.mem)) { if (r.status !== 'fila') continue; try { r.eid = r.eid || cxEid(id); await cxPut(r, mkBody(r).body); r.status = 'enviado'; r.enviadoEm = new Date().toISOString().slice(0, 16); delete r.filaEm; await stPut(id, r); n++ } catch (e) { break } } if (n) toast(n + ' RDO(s) da fila enviado(s) ao planejamento', 4500); return n > 0 }
let cxBusy = false;
async function cxSync(manual) {
  if (!cxOn() || cxBusy || !A.sess) return; if (!navigator.onLine) { if (manual) toast('Sem internet: mostrando o que já estava no aparelho'); return }
  cxBusy = true; const ob = A.obraId; let mud = false;
  try {
    mud = await cxFila();
    const L = await cxCall({ op: 'list', since: A.cx.since || 0 }); if (ob !== A.obraId) return;
    for (const i of L.items) if (i.del && A.cx.items[i.eid]) { delete A.cx.items[i.eid]; mud = true }
    const need = L.items.filter(i => !i.del && (!A.cx.items[i.eid] || A.cx.items[i.eid].rev < i.rev)).map(i => i.eid);
    for (let k = 0; k < need.length; k += 3) { const G = await cxCall({ op: 'get', eids: need.slice(k, k + 3) }); for (const g of G.items) { try { A.cx.items[g.eid] = { rev: g.rev, ts: g.ts, byh: g.byh, body: JSON.parse(new TextDecoder().decode(await dec(await obraKey(ob), b64d(g.blob)))) }; mud = true } catch (e) { } } }
    A.cx.since = Math.max(A.cx.since || 0, ...L.items.map(i => i.ts)); A.cx.em = new Date().toISOString().slice(0, 16); await cxSave();
    if (manual) toast('Atualizado · ' + cxList().length + ' RDO(s) da equipe aguardando o painel');
  } catch (e) { if (manual) toast('Não foi possível atualizar: ' + (e.message || e), 5000) } finally { cxBusy = false }
  if (mud && A.view === 'home') home(); if (mud && A.view === 'ed' && isX() && !cur()) goHome() }

/* ---------- obras ---------- */
async function loadObras() { try { A.obras = (await getJSON('obras/obras.json')).obras || [] } catch (e) { A.obras = [] } }
async function openObra(id) {
  A.obraId = id; await kvSet('obra', id);
  try { A.cfg = await getEncJSON(base() + 'config.enc') } catch (e) { toast('Não foi possível abrir a obra (sem internet na primeira vez?)', 6000); A.cfg = null; return showObras() }
  try { A.hist = (await getEncJSON(base() + 'hist.enc')).rdos || [] } catch (e) { A.hist = [] }
  A.hist.sort((a, b) => (b.data || '').localeCompare(a.data || '') || (b.n || 0) - (a.n || 0));
  A.mem = await stAll(id); IMGS.clear(); A.byh = await sha256hex('by:' + (A.sess ? A.sess.login : '')); await cxLoad();
  $('#tObra').textContent = A.cfg.obra.nome;
  $('#logo').src = base() + (A.cfg.logo || 'logo.png');
  $('#bObra').classList.remove('hide'); $('#bObra').textContent = 'Obra · ' + (A.sess ? A.sess.nome.split(' ')[0] : '');
  A.sel = null; A.view = 'home'; render(); cxSync();
}
function showObras() {
  A.view = 'obras'; $('#foot').classList.add('hide');
  const L = A.obras.filter(o => A.sess && A.sess.obras[o.id]);
  $('#app').innerHTML = `<div class="card"><h2>Escolha a obra</h2><div class="obras">${L.map(o => `<button class="it" data-obra="${esc(o.id)}"><div class="d"><b>${esc(o.nome)}</b><span>${esc(o.cliente || '')}</span></div><span class="tag">${o.id === A.obraId ? 'Atual' : 'Abrir'}</span></button>`).join('') || '<p class="mut">Nenhuma obra liberada para o seu usuário. Fale com o administrador.</p>'}</div></div>
  <div class="card"><div class="bar"><div class="d" style="flex:1"><b>${esc(A.sess ? A.sess.nome : '')}</b><div class="mut" style="font-size:13px">usuário ${esc(A.sess ? A.sess.login : '')}</div></div><button class="btn" id="bSair">Sair</button></div>
  <p class="mut" style="font-size:12.5px;margin:10px 0 0">Ao sair, os RDOs ainda não enviados ficam guardados neste aparelho e voltam quando você entrar de novo.</p></div>`;
  $('#tSub').textContent = 'Diário de obra';
}

/* ---------- login ---------- */
async function loadUsers() { try { A.users = (await getJSON('users.json')).usuarios || {} } catch (e) { A.users = null } }
function showLogin(msg) {
  A.view = 'login'; $('#foot').classList.add('hide'); $('#bObra').classList.add('hide'); $('#tObra').textContent = 'RDO · Diário de obra'; $('#tSub').textContent = 'Entrar'; $('#logo').src = 'icons/icon-192.png';
  $('#app').innerHTML = `<div class="card" style="max-width:420px;margin:20px auto"><h2>Entrar</h2>${msg ? `<div class="warn">${esc(msg)}</div>` : ''}
   <form id="fLogin" class="g" autocomplete="on"><label class="f">Usuário<input id="lgU" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
   <label class="f">Senha<input id="lgP" name="password" type="password" autocomplete="current-password" required></label>
   <button class="btn pri" type="submit" id="bLogin">Entrar</button></form>
   <p class="mut" style="font-size:12.5px;margin:12px 0 0">Usuário e senha são fornecidos pelo administrador. Depois de entrar, o app funciona sem internet.</p></div>`;
}
async function doLogin(u, p) {
  const btn = $('#bLogin'); btn.disabled = true; btn.textContent = 'Entrando…';
  try {
    if (!A.users) await loadUsers();
    if (!A.users) throw new Error('Sem internet: para entrar pela primeira vez é preciso estar online.');
    const login = u.trim().toLowerCase(), lid = await sha256hex(APP_SALT + ':' + login), e = A.users[lid];
    if (!e) throw new Error('Usuário ou senha incorretos.');
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(p), 'PBKDF2', false, ['deriveKey']);
    const kek = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64d(e.salt), iterations: e.iter || 310000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    let pl; try { pl = JSON.parse(new TextDecoder().decode(await dec(kek, b64d(e.blob)))) } catch (x) { throw new Error('Usuário ou senha incorretos.') }
    A.sess = { login: pl.login || login, nome: pl.nome || login, obras: pl.obras || {}, lid, blob: e.blob, em: new Date().toISOString().slice(0, 16) };
    await kvSet('sessao', A.sess); for (const k in KEYS) delete KEYS[k]; for (const k in EKEYS) delete EKEYS[k];
    await afterLogin();
  } catch (x) { toast(x.message || String(x), 5000); btn.disabled = false; btn.textContent = 'Entrar' }
}
async function afterLogin() {
  const ids = A.obras.filter(o => A.sess.obras[o.id]).map(o => o.id);
  if (!A.obras.length) ids.push(...Object.keys(A.sess.obras));
  $('#bObra').classList.remove('hide');
  let id = await kvGet('obra'); if (!ids.includes(id)) id = ids.length === 1 ? ids[0] : null;
  if (id) await openObra(id); else showObras();
}
async function sair() { if (!await ask('<h3>Sair deste aparelho?</h3><p class="mut" style="margin:6px 0 0">Para entrar de novo será preciso usuário, senha e internet. Os RDOs não enviados continuam guardados.</p>', 'Sair')) return; A.sess = null; for (const k in KEYS) delete KEYS[k]; for (const k in EKEYS) delete EKEYS[k]; IMGS.clear(); await tx('kv', 'readwrite', s => s.delete('sessao')); try { localStorage.removeItem('rdo.sessao') } catch (e) { } A.cfg = null; showLogin() }

/* ---------- novo RDO ---------- */
function novo(from, data) {
  const L = drafts(), H = A.hist, X = cxOn() ? cxList().filter(r => !r._b.acao) : [], hoje = iso(new Date());
  let b = from;
  if (!b) { b = [L[0], X[0], H[0]].filter(Boolean).sort((p, q) => (q.data || '').localeCompare(p.data || ''))[0] || A.cfg.last || {} }
  const n = Math.max(0, (A.cfg.nextN || 1) - 1, ...H.map(r => +r.n || 0), ...L.map(r => +r.n || 0), ...X.map(r => +r.n || 0)) + 1;
  const usadas = new Set([...H.map(r => r.data), ...L.map(r => r.data), ...X.map(r => r.data)]);
  let dt = data || hoje; if (!data) while (usadas.has(dt)) dt = addD(dt, 1);
  const r = {
    n, data: dt, status: 'rascunho', resp: b.resp || '', contratada: b.contratada || '', contrato: b.contrato || A.cfg.obra.contrato || '',
    entrada: b.entrada || '07:00', saida: b.saida || '17:00', intIni: b.intIni || '12:00', intFim: b.intFim || '13:00',
    clima: { manha: { tempo: '', cond: 'Praticável' }, tarde: { tempo: '', cond: 'Praticável' }, noite: { tempo: '', cond: '' } },
    mo: (b.mo || []).map(x => ({ g: x.g, f: x.f, q: x.q })), eq: (b.eq || []).map(x => ({ n: x.n, q: x.q })),
    at: (b.at || []).filter(a => a.st !== 'Concluída').map(a => ({ d: a.d, st: a.st === 'Iniciada' ? 'Em andamento' : a.st })), obs: '', fotos: [], criadoEm: new Date().toISOString().slice(0, 16)
  };
  const id = 'o' + Date.now().toString(36); A.mem[id] = r; A.sel = id; save(true); openEd(); toast(`RDO nº ${n} criado — equipe, equipamentos e atividades em andamento copiados de ${b.n ? 'nº ' + b.n : 'base'}`, 4500);
}

/* ---------- telas ---------- */
function render() { if (A.view === 'login') return; if (A.view === 'obras') return showObras(); if (!A.cfg) return; if (A.view === 'ed' && cur()) return editor(); A.view = 'home'; home() }
function openEd() { A.view = 'ed'; if (location.hash !== '#rdo') history.pushState({ ed: 1 }, '', '#rdo'); render(); window.scrollTo(0, 0) }
function goHome() { clearTimeout(svT); save(true); if (location.hash === '#rdo') return history.back(); A.view = 'home'; A.sel = null; render() }
window.addEventListener('popstate', () => { if (A.view === 'ed' && location.hash !== '#rdo') { clearTimeout(svT); save(true); A.view = 'home'; A.sel = null; render() } });

function home() {
  const hoje = iso(new Date()), L = drafts(), H = A.hist, hd = new Set(H.map(h => h.data));
  const dHoje = L.find(r => r.data === hoje), hHoje = H.find(r => r.data === hoje);
  const meus = L.filter(r => !(r.status === 'enviado' && hd.has(r.data)));
  $('#tSub').textContent = `${dow(hoje)}, ${fdl(hoje)}`;
  const isIOS = /iphone|ipad|ipod/i.test(navigator.userAgent), standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone;
  const item = (r, tag, k) => { const t = tot(r); return `<button class="it" data-open="${k}"><div class="d"><b>RDO nº ${esc(r.n)} · ${fdl(r.data)}</b><span>${dow(r.data)} · ${t.mo} pessoas · ${(r.at || []).length} atividades · ${r.nf != null ? r.nf : (r.fotos || []).length} fotos</span></div>${tag}</button>` };
  const HL = A.showAll ? H : H.slice(0, 10);
  $('#app').innerHTML = `
  ${isIOS && !standalone ? '<div class="warn">No iPhone, para instalar: toque em <b>Compartilhar</b> e depois em <b>Adicionar à Tela de Início</b>.</div>' : ''}
  <div class="card"><h2>RDO de hoje</h2><div class="hero"><div style="flex:1;min-width:200px"><div class="big">${fdl(hoje)}</div><div class="mut">${dow(hoje)}</div></div>
   ${dHoje ? `<button class="btn pri" data-open="${dHoje.id}">${dHoje.status === 'enviado' ? 'Ver RDO enviado' : 'Continuar RDO nº ' + esc(dHoje.n)}</button>` : hHoje ? `<span class="tag ok">RDO nº ${esc(hHoje.n)} já está no painel</span><button class="btn" data-open="h:${hHoje.id}">Ver</button>` : `<button class="btn pri" id="bHoje">Começar RDO de hoje</button>`}</div></div>
  <div class="card"><div class="bar" style="margin-bottom:10px"><h2 style="margin:0">Meus RDOs</h2><span class="sp"></span><button class="btn sm" id="bNovo">+ RDO de outra data</button></div>
   <div class="lst">${meus.map(r => item(r, r.status === 'enviado' ? `<span class="tag ok">Enviado ${r.enviadoEm ? fdl(r.enviadoEm.slice(0, 10)).slice(0, 5) : ''}</span>` : r.status === 'fila' ? '<span class="tag red">Na fila</span>' : (r.correcao ? '<span class="tag red">Correção</span>' : '<span class="tag red">Rascunho</span>'), r.id)).join('') || '<p class="mut" style="margin:0">Nenhum RDO em preenchimento neste aparelho.</p>'}</div></div>
  ${cxOn() ? (() => { const X = cxList(); const nm = r => esc(((r._b.enviadoPor || {}).nome || '').split(' ')[0] || 'equipe'); return `<div class="card"><div class="bar" style="margin-bottom:10px"><h2 style="margin:0">Enviados pela equipe <span class="mut" style="font-weight:400;font-size:13px">(aguardando o painel)</span></h2><span class="sp"></span><button class="btn sm" id="bCx">↻ Atualizar</button></div>
   <div class="lst">${X.map(r => r._b.acao === 'excluir' ? `<div class="it"><div class="d"><b>Pedido de exclusão · RDO nº ${esc(r.n)} · ${fdl(r.data)}</b><span>${esc(r._b.motivo || '')}</span></div><span class="tag red">${nm(r)}</span></div>` : item(r, `<span class="tag ${r._b.correcao ? 'red' : 'ok'}">${r._b.correcao ? 'Correção · ' : ''}${nm(r)}</span>`, 'x:' + r.eid)).join('') || '<p class="mut" style="margin:0">Nenhum RDO aguardando o painel.</p>'}</div>
   <p class="mut" style="font-size:12px;margin:10px 0 0">${A.cx.em ? 'Atualizado em ' + fdl(A.cx.em.slice(0, 10)) + ' ' + A.cx.em.slice(11, 16) : 'Ainda não atualizado'} · os RDOs saem desta lista quando entram no painel</p></div>` })() : ''}
  <div class="card"><h2>Histórico da obra <span class="mut" style="font-weight:400;font-size:13px">(${H.length} RDOs no painel)</span></h2>
   <div class="lst">${HL.map(r => item(r, `<span class="tag">${esc(r.status || '')}</span>`, 'h:' + r.id)).join('') || '<p class="mut" style="margin:0">Sem histórico.</p>'}</div>
   ${H.length > 10 ? `<div class="bar" style="margin-top:10px"><button class="btn sm" id="bAll">${A.showAll ? 'Mostrar menos' : 'Mostrar todos (' + H.length + ')'}</button></div>` : ''}
   <p class="mut" style="font-size:12px;margin:10px 0 0">Dados da obra atualizados em ${fdl(A.cfg.geradoEm)} · app ${APP_VER}</p></div>`;
  $('#foot').classList.add('hide');
}

function editor() {
  const r = cur(), H = isRO(), E = $('#app'); const dis = H ? ' disabled' : '';
  const inp = (k, v, t = 'text', a = '') => `<input data-k="${k}" type="${t}" value="${esc(v ?? '')}"${a}${dis}>`;
  const sel = (k, v, o) => `<select data-k="${k}"${dis}><option value=""></option>${o.map(x => `<option${x === v ? ' selected' : ''}>${esc(x)}</option>`).join('')}</select>`;
  const pz = prazo(r), t = tot(r), c = r.clima || {};
  const step = (k, q) => `<div class="step"><button data-step="${k}" data-d="-1" aria-label="Menos">−</button><input data-k="${k}" type="number" inputmode="numeric" min="0" step="1" value="${+q || 0}"${dis}><button data-step="${k}" data-d="1" aria-label="Mais">+</button></div>`;
  const moG = (g, tit) => `<h3 style="margin:12px 0 4px">${tit} <span class="mut" id="T${g}">(${g === 'p' ? t.p : t.t})</span></h3>${(r.mo || []).map((x, i) => x.g !== g ? '' : `<div class="qrow"><input class="nm" data-k="mo.${i}.f" value="${esc(x.f)}" aria-label="Função"${dis}>${step('mo.' + i + '.q', x.q)}${H ? '<span></span>' : `<button class="x" data-del="mo.${i}" aria-label="Remover">×</button>`}</div>`).join('')}${H ? '' : `<button class="btn sm" data-add="mo.${g}" style="margin-top:6px">+ função</button>`}`;
  const fotos = H ? (r.fotos || []).map(p => `<figure>${p.img ? `<img src="${p.img}" data-full="${p.img}" data-cap="${esc(p.leg || '')}" alt="">` : `<img src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 4 3'/%3E" data-pk="${esc(p.pk || r.id)}" data-fn="${esc(p.f)}" data-cap="${esc(p.leg || '')}" alt="">`}<figcaption>${esc(p.leg || '')}</figcaption></figure>`).join('')
    : (r.fotos || []).map((p, i) => `<figure>${p.img ? `<img src="${p.img}" data-full="${p.img}"` : `<img src="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 4 3'/%3E" data-pk="${esc(r.correcao ? r.correcao.id : '')}" data-fn="${esc(p.f || '')}"`} data-cap="${esc(p.leg || '')}" alt=""><button class="x" data-del="fotos.${i}" aria-label="Remover foto">×</button><textarea data-k="fotos.${i}.leg" rows="2" class="${p.leg ? '' : 'miss'}" placeholder="Legenda: local – serviço executado">${esc(p.leg || '')}</textarea></figure>`).join('');
  E.innerHTML = `<div class="${H ? 'ro' : ''}">
  <div class="card"><div class="bar"><button class="btn sm" id="bBack">‹ Voltar</button><span class="sp"></span>${H ? `<button class="btn sm" id="bFrom">Novo RDO a partir deste</button>` : ''}${isX() ? `<span class="tag ok">Enviado por ${esc((r._b.enviadoPor || {}).nome || 'equipe')} · aguardando o painel</span>` : H ? '<span class="tag">Histórico · somente leitura</span>' : r.correcao && r.status !== 'enviado' ? `<span class="tag red">Correção do RDO nº ${esc(r.correcao.n)} · rascunho</span>` : r.status === 'enviado' ? `<span class="tag ok">Enviado ${r.enviadoEm ? fdl(r.enviadoEm.slice(0, 10)) + ' ' + r.enviadoEm.slice(11, 16) : ''}</span>` : r.status === 'fila' ? '<span class="tag red">Na fila · vai sozinho quando a internet voltar</span>' : '<span class="tag red">Rascunho · salvo neste aparelho</span>'}</div>
   <div class="big" style="font-size:19px;font-weight:700;margin-top:10px">RDO nº ${esc(r.n)} · ${fdl(r.data)}</div><div class="mut">${dow(r.data)} · ${esc(A.cfg.obra.nome)}</div></div>
  <details class="sec" open><summary>Dados do relatório</summary><div class="in"><div class="g g4">
   <label class="f">Nº do relatório${inp('n', r.n, 'number', ' inputmode="numeric" min="1"')}</label>
   <label class="f">Data${inp('data', r.data, 'date')}</label>
   <label class="f">Responsável${inp('resp', r.resp)}</label>
   <label class="f">Contratada${inp('contratada', r.contratada)}</label>
   <label class="f">Contrato${inp('contrato', r.contrato)}</label>
   <label class="f">Prazo contratual<input value="${pz.P} dias" disabled></label>
   <label class="f">Prazo decorrido<input id="pDec" value="${pz.dec} dias" disabled></label>
   <label class="f">Prazo a vencer<input id="pRest" value="${pz.rest} dias" disabled></label></div></div></details>
  <details class="sec" open><summary>Horário e clima</summary><div class="in"><div class="g g3">
   <label class="f">Entrada${inp('entrada', r.entrada, 'time')}</label><label class="f">Saída${inp('saida', r.saida, 'time')}</label><label class="f">Horas trabalhadas<input id="hT" value="${horas(r)}" disabled></label>
   <label class="f">Intervalo – início${inp('intIni', r.intIni, 'time')}</label><label class="f">Intervalo – fim${inp('intFim', r.intFim, 'time')}</label></div>
   <table class="clima" style="margin-top:12px"><tr><td></td><td class="mut" style="font-size:12.5px">Tempo</td><td class="mut" style="font-size:12.5px">Condição</td></tr>${[['manha', 'Manhã'], ['tarde', 'Tarde'], ['noite', 'Noite']].map(([k, l]) => `<tr><td>${l}</td><td>${sel('clima.' + k + '.tempo', (c[k] || {}).tempo, TEMPO)}</td><td>${sel('clima.' + k + '.cond', (c[k] || {}).cond, COND)}</td></tr>`).join('')}</table>
   ${H ? '' : '<p class="mut" style="font-size:12.5px;margin:6px 0 0">O planejamento confere o clima com o gráfico de chuvas ao receber.</p>'}</div></details>
  <details class="sec" open><summary>Mão de obra <span class="n" id="Tmo">(${t.mo})</span></summary><div class="in">${moG('p', 'Própria')}${moG('t', 'Terceiros')}</div></details>
  <details class="sec"><summary>Equipamentos <span class="n" id="Teq">(${t.eq})</span></summary><div class="in">${(r.eq || []).map((x, i) => `<div class="qrow"><input class="nm" data-k="eq.${i}.n" value="${esc(x.n)}" aria-label="Equipamento"${dis}>${step('eq.' + i + '.q', x.q)}${H ? '<span></span>' : `<button class="x" data-del="eq.${i}" aria-label="Remover">×</button>`}</div>`).join('')}${H ? '' : '<button class="btn sm" data-add="eq" style="margin-top:6px">+ equipamento</button>'}</div></details>
  <details class="sec" open><summary>Atividades <span class="n">(${(r.at || []).length})</span></summary><div class="in">
   ${H ? '' : '<div class="bar" style="margin-bottom:6px"><button class="btn sm" id="bCr">+ Do cronograma</button><button class="btn sm" data-add="at">+ Atividade</button></div>'}
   ${(r.at || []).map((a, i) => `<div class="atr"><div><textarea data-k="at.${i}.d" rows="2" aria-label="Descrição"${dis}>${esc(a.d || '')}</textarea>${sel('at.' + i + '.st', a.st, AST)}</div>${H ? '<span></span>' : `<button class="x" data-del="at.${i}" aria-label="Remover">×</button>`}</div>`).join('') || '<p class="mut" style="margin:4px 0">Nenhuma atividade.</p>'}</div></details>
  <details class="sec" ${r.obs ? 'open' : ''}><summary>Ocorrências / observações</summary><div class="in"><textarea data-k="obs" rows="4" placeholder="Visitas, entregas de material, acidentes, paralisações, solicitações da fiscalização…"${dis}>${esc(r.obs || '')}</textarea></div></details>
  <details class="sec" open><summary>Fotos <span class="n">(${(r.fotos || []).length})</span></summary><div class="in">
   ${H ? '' : '<div class="bar" style="margin-bottom:10px"><button class="btn" id="bCam">📷 Tirar foto</button><button class="btn" id="bGal">🖼 Galeria</button></div>'}
   <div class="ph">${fotos || '<p class="mut" style="margin:0">Sem fotos.</p>'}</div></div></details>
  </div>`;
  E.querySelectorAll('textarea').forEach(grow); loadImgs();
  const F = $('#foot'); F.classList.remove('hide');
  if (isX()) { if (r._mine) F.innerHTML = '<button class="btn" id="bRet">Retirar envio</button>'; else F.classList.add('hide') } else F.innerHTML = H ? `<button class="btn" id="bPedExc">Excluir</button><button class="btn pri" id="bCorr">Editar</button>` : `<button class="btn" id="bDel">${r.correcao ? 'Descartar' : 'Excluir'}</button><button class="btn wa" id="bSend">Enviar ao planejamento</button>`;
  $('#tSub').textContent = `RDO nº ${r.n} · ${fdl(r.data)}`;
}
function grow(t) { t.style.height = 'auto'; t.style.height = t.scrollHeight + 2 + 'px' }
function setP(o, p, v) { const k = p.split('.'); let x = o; for (let i = 0; i < k.length - 1; i++) { const kk = isNaN(k[i]) ? k[i] : +k[i]; x[kk] = x[kk] ?? {}; x = x[kk] } x[isNaN(k[k.length - 1]) ? k[k.length - 1] : +k[k.length - 1]] = v }
function getP(o, p) { return p.split('.').reduce((x, k) => x == null ? x : x[isNaN(k) ? k : +k], o) }
function live() { const r = cur(), t = tot(r), pz = prazo(r); const s = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = v }; s('Tp', `(${t.p})`); s('Tt', `(${t.t})`); s('Tmo', `(${t.mo})`); s('Teq', `(${t.eq})`); const h = $('#hT'); if (h) h.value = horas(r); const a = $('#pDec'); if (a) { a.value = pz.dec + ' dias'; $('#pRest').value = pz.rest + ' dias' } }

/* ---------- fotos ---------- */
function shrink(f) { return new Promise(res => { const img = new Image(); img.onload = () => { const k = Math.min(1, 1600 / Math.max(img.width, img.height)), c = document.createElement('canvas'); c.width = Math.round(img.width * k); c.height = Math.round(img.height * k); c.getContext('2d').drawImage(img, 0, 0, c.width, c.height); URL.revokeObjectURL(img.src); res(c.toDataURL('image/jpeg', .8)) }; img.onerror = () => res(null); img.src = URL.createObjectURL(f) }) }
async function addFotos(files) { const r = A.mem[A.sel]; if (!r) return; toast('Preparando ' + files.length + ' foto(s)…', 30000); let ok = 0; for (const f of files) { const d = await shrink(f); if (d) { r.fotos.push({ img: d, leg: '', nome: f.name || 'foto.jpg' }); ok++ } } dirty(); save(true); editor(); toast(ok + ' foto(s) adicionada(s) — escreva a legenda de cada uma') }

/* ---------- cronograma ---------- */
function crono() { const r = A.mem[A.sel]; if (!r || !r.data) return; const D = r.data, have = new Set((r.at || []).map(a => nrm(a.d))); let n = 0;
  (A.cfg.tasks || []).filter(t => t[1] <= D && t[2] >= D).forEach(t => { if (have.has(nrm(t[0]))) return; r.at.push({ d: t[0], st: t[1] === D ? 'Iniciada' : 'Em andamento' }); n++ });
  if (n) dirty(); save(true); editor(); toast(n ? `${n} atividade(s) do cronograma adicionada(s) — revise a descrição` : 'Nenhuma tarefa nova do cronograma nesta data') }

/* ---------- envio ---------- */
function ask(html, ok, cancel = 'Voltar') { return new Promise(res => { $('#dlgIn').innerHTML = html + `<div class="bar" style="margin-top:14px;justify-content:flex-end"><button class="btn" data-a="0">${cancel}</button><button class="btn pri" data-a="1">${ok}</button></div>`; const d = $('#dlg'); const h = e => { const b = e.target.closest('[data-a]'); if (!b) return; d.removeEventListener('click', h); d.close(); res(b.dataset.a === '1') }; d.addEventListener('click', h); d.onclose = () => res(false); d.showModal() }) }
async function compartilhar(body, nm, txt) {
  const file = new File([JSON.stringify(body)], nm, { type: 'text/plain' });
    let ok = false;
  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    try { await navigator.share({ files: [file], title: nm, text: txt }); ok = true } catch (e) { if (e && e.name === 'AbortError') { toast('Envio cancelado'); return false } }
  }
  if (!ok) {
    const a = document.createElement('a'); a.href = URL.createObjectURL(file); a.download = nm; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    const go = await ask(`<h3>Arquivo salvo: ${esc(nm)}</h3><p class="mut" style="margin:8px 0 0">Este aparelho não abre o WhatsApp com o arquivo direto. Abra a conversa do planejamento no WhatsApp e <b>anexe o arquivo</b> que foi salvo em Downloads.</p>`, 'Abrir WhatsApp', 'Fechar');
    if (go) window.open('https://wa.me/?text=' + encodeURIComponent(txt + '\n(arquivo do RDO em anexo)'), '_blank');
    ok = true;
  }
  return true;
}
function corrigir() { const h = cur(); if (!h) return;
  const ex = Object.entries(A.mem).find(([id, r]) => r.correcao && r.correcao.id === h.id && r.status !== 'enviado');
  history.replaceState(null, '', location.pathname); A.view = 'home';
  if (ex) { A.sel = ex[0]; return openEd() }
  const r = clone(h); delete r.id; delete r.nf; delete r.legs; r.status = 'rascunho'; r.correcao = { id: h.id, n: h.n, data: h.data, statusOriginal: h.status || '' };
  r.fotos = (h.fotos || []).map((p, k) => ({ f: p.f, orig: k, leg: p.leg || '' }));
  const id = 'c' + Date.now().toString(36); A.mem[id] = r; A.sel = id; save(true); openEd(); toast(`Editando o RDO nº ${h.n}. Ao terminar, toque em Enviar ao planejamento: a correção substitui o RDO no painel.`, 6000) }
async function pedirExclusao() { const h = cur(); if (!h) return;
  if (!await ask(`<h3>Pedir a exclusão do RDO nº ${esc(h.n)} de ${fdl(h.data)}?</h3><p class="mut" style="margin:6px 0 8px">O pedido vai ao planejamento, que confirma a exclusão no painel.</p><label class="f">Motivo<textarea id="exMot" rows="2" placeholder="Ex.: lançado em duplicidade"></textarea></label>`, 'Enviar pedido')) return;
  const mot = (document.getElementById('exMot') || {}).value || '';
  const sig = A.cfg.obra.sigla || A.obraId.toUpperCase(), exp = new Date().toISOString().slice(0, 16);
  const body = { tipo: 'rdo-app', v: 1, acao: 'excluir', obraId: A.obraId, obra: A.cfg.obra.nome, app: APP_VER, exportadoEm: exp, enviadoPor: A.sess ? { login: A.sess.login, nome: A.sess.nome } : null, alvo: { id: h.id, n: h.n, data: h.data }, motivo: mot, rdo: { n: h.n, data: h.data } };
  if (cxOn()) { try { await cxPut({ eid: cxEid('x' + Date.now().toString(36)) }, body); toast('Pedido de exclusão enviado ao planejamento', 4000); cxSync(); return } catch (e) { if (!await ask(`<h3>Não foi possível enviar agora</h3><p class="mut" style="margin:6px 0 0">${navigator.onLine ? esc(e.message || e) : 'Sem internet.'}</p>`, 'Enviar pelo WhatsApp', 'Cancelar')) return } }
  if (await compartilhar(body, `${sig}_RDO_n${h.n}_${fdp(h.data)}_EXCLUIR.rdo.txt`, `Pedido de EXCLUSÃO do RDO nº ${h.n} · ${fdl(h.data)} · ${A.cfg.obra.nome}${mot ? '\nMotivo: ' + mot : ''}${A.sess ? '\nEnviado por: ' + A.sess.nome : ''}`)) toast('Pedido de exclusão enviado ao planejamento', 4000) }
async function enviar() {
  const r = A.mem[A.sel]; if (!r) return; clearTimeout(svT); save(true);
  const w = [], t = tot(r), c = r.clima || {};
  if (!r.data) w.push('Data não informada');
  if (!r.resp) w.push('Responsável não informado');
  if (!(c.manha || {}).tempo || !(c.tarde || {}).tempo) w.push('Clima da manhã e da tarde');
  if (!t.mo) w.push('Mão de obra zerada');
  if (!(r.at || []).some(a => (a.d || '').trim())) w.push('Nenhuma atividade descrita');
  const sl = (r.fotos || []).filter(p => !(p.leg || '').trim()).length; if (sl) w.push(`${sl} foto(s) sem legenda`);
  if (!(r.fotos || []).length) w.push('Nenhuma foto');
  if (w.length && !await ask(`<h3>Antes de enviar, confira:</h3><ul style="margin:8px 0 0 18px;padding:0">${w.map(x => `<li>${esc(x)}</li>`).join('')}</ul>`, 'Enviar mesmo assim', 'Corrigir')) return;
  const { body, nm, txt, exp } = mkBody(r);
  if (cxOn()) {
    r.eid = r.eid || cxEid(A.sel); toast('Enviando ao planejamento…', 120000);
    try { await cxPut(r, body); r.status = 'enviado'; r.enviadoEm = exp; r.exportadoEm = exp; delete r.alteradoAposEnvio; delete r.viaWa; delete r.filaEm; await stPut(A.sel, r); editor(); toast('RDO enviado · a equipe e o planejamento já podem ver', 4500); return }
    catch (e) {
      const wa = await ask(`<h3>Não foi possível enviar agora</h3><p class="mut" style="margin:6px 0 0">${navigator.onLine ? 'Falha na conexão (' + esc(e.message || e) + ').' : 'Sem internet.'} Deixando <b>na fila</b>, o RDO é enviado sozinho quando a conexão voltar. Se for urgente, envie pelo WhatsApp.</p>`, 'Enviar pelo WhatsApp', 'Deixar na fila');
      if (!wa) { r.status = 'fila'; r.filaEm = exp; await stPut(A.sel, r); editor(); toast('RDO na fila · vai sozinho quando a internet voltar', 4500); return }
    }
  }
  if (!await compartilhar(body, nm, txt)) return;
  r.status = 'enviado'; r.enviadoEm = exp; r.exportadoEm = exp; delete r.alteradoAposEnvio; if (cxOn()) r.viaWa = true; stPut(A.sel, r); editor(); toast('RDO enviado ao planejamento', 4000);
}
function mkBody(r) {
  const t = tot(r), sig = A.cfg.obra.sigla || A.obraId.toUpperCase();
  const nm = `${sig}_RDO_n${r.n}_${fdp(r.data)}.rdo.txt`;
  const exp = new Date().toISOString().slice(0, 16);
  const body = { tipo: 'rdo-app', v: 1, obraId: A.obraId, obra: A.cfg.obra.nome, app: APP_VER, exportadoEm: exp, enviadoPor: A.sess ? { login: A.sess.login, nome: A.sess.nome } : null, rdo: clone(r) };
  delete body.rdo.status; delete body.rdo.enviadoEm; delete body.rdo.alteradoAposEnvio; delete body.rdo.eid; delete body.rdo.filaEm; delete body.rdo.viaWa; delete body.rdo.exportadoEm;
  const txt = `RDO nº ${r.n} · ${fdl(r.data)} · ${A.cfg.obra.nome}\n${t.mo} pessoas · ${(r.at || []).length} atividades · ${(r.fotos || []).length} fotos\nResponsável: ${r.resp || '—'}${A.sess ? '\nEnviado por: ' + A.sess.nome : ''}`;
  if (r.correcao) { body.correcao = r.correcao; body.rdo.fotos = (r.fotos || []).map(p => p.img ? { img: p.img, leg: p.leg || '', nome: p.nome } : { orig: p.orig, leg: p.leg || '' }); delete body.rdo.correcao }
  return { body, nm, txt, exp };
}

/* ---------- eventos ---------- */
document.addEventListener('click', async e => {
  const t = e.target;
  const ob = t.closest('[data-obra]'); if (ob) return openObra(ob.dataset.obra);
  if (t.id === 'bSair') return sair();
  if (t.id === 'bObra') return showObras();
  if (t.id === 'bInst' && A.inst) { A.inst.prompt(); A.inst = null; $('#bInst').classList.add('hide'); return }
  if (t.id === 'bUpd') { const w = A.reg && A.reg.waiting; if (w) w.postMessage('skip'); else location.reload(); return }
  const op = t.closest('[data-open]'); if (op) { A.sel = op.dataset.open; return openEd() }
  if (t.id === 'bHoje') return novo(null, iso(new Date()));
  if (t.id === 'bNovo') return novo();
  if (t.id === 'bAll') { A.showAll = !A.showAll; return home() }
  if (t.id === 'bCx') return cxSync(true);
  if (t.id === 'bRet') { const x = cur(); if (!x || !await ask(`<h3>Retirar o envio do RDO nº ${esc(x.n)} de ${fdl(x.data)}?</h3><p class="mut" style="margin:6px 0 0">Ele sai da lista da equipe e não vai para o painel.</p>`, 'Retirar')) return; try { await cxCall({ op: 'del', eid: x.eid, byh: A.byh }); delete A.cx.items[x.eid]; await cxSave(); toast('Envio retirado'); goHome() } catch (e) { toast('Não foi possível retirar: ' + (e.message || e), 5000) } return }
  if (t.id === 'bBack') return goHome();
  if (t.id === 'bCorr') return corrigir();
  if (t.id === 'bPedExc') return pedirExclusao();
  if (t.id === 'bFrom') { const h = cur(); history.replaceState(null, '', location.pathname); A.view = 'home'; return novo(h) }
  const im = t.closest('.ph img'); if (im) { $('#vCap').textContent = im.dataset.cap || ''; if (im.dataset.pk) { $('#vImg').src = im.src; pack(im.dataset.pk, 'f').then(m => { if (m[im.dataset.fn]) $('#vImg').src = m[im.dataset.fn] }).catch(() => { }) } else $('#vImg').src = im.dataset.full; return $('#viewer').showModal() }
  const r = A.mem[A.sel]; if (!r || A.view !== 'ed') return;
  const st = t.closest('[data-step]'); if (st) { const k = st.dataset.step, v = Math.max(0, (+getP(r, k) || 0) + +st.dataset.d); setP(r, k, v); st.parentElement.querySelector('input').value = v; dirty(); live(); save(); return }
  const ad = t.closest('[data-add]'); if (ad) { const k = ad.dataset.add; if (k.startsWith('mo.')) r.mo.push({ g: k.slice(3), f: '', q: 0 }); if (k === 'eq') r.eq.push({ n: '', q: 0 }); if (k === 'at') r.at.push({ d: '', st: 'Em andamento' }); dirty(); save(true); editor(); return }
  const dl = t.closest('[data-del]'); if (dl) { const [k, i] = dl.dataset.del.split('.'); if (k === 'fotos' && !await ask('<h3>Remover esta foto?</h3>', 'Remover')) return; r[k].splice(+i, 1); dirty(); save(true); editor(); return }
  if (t.id === 'bCr') return crono();
  if (t.id === 'bCam') return $('#inCam').click();
  if (t.id === 'bGal') return $('#inGal').click();
  if (t.id === 'bSend') return enviar();
  if (t.id === 'bDel') { const naCx = cxOn() && r.eid && r.status === 'enviado' && !r.viaWa && A.cx.items[r.eid]; if (!await ask(`<h3>Excluir o RDO nº ${esc(r.n)} de ${fdl(r.data)} deste aparelho?</h3><p class="mut" style="margin:6px 0 0">${naCx ? 'Ele também sai da lista da equipe e não vai para o painel.' : r.status === 'enviado' ? 'Ele já foi enviado ao planejamento; o envio não é afetado.' : 'O rascunho e as fotos dele serão apagados.'}</p>`, 'Excluir')) return;
    if (naCx) { try { await cxCall({ op: 'del', eid: r.eid, byh: A.byh }); delete A.cx.items[r.eid]; await cxSave() } catch (e) { return toast('Sem conexão: não foi possível retirar o envio. Tente de novo com internet.', 5000) } }
    await stDel(A.sel); delete A.mem[A.sel]; goHome() }
});
document.addEventListener('submit', e => { if (e.target.id === 'fLogin') { e.preventDefault(); doLogin($('#lgU').value, $('#lgP').value) } });
document.addEventListener('input', e => { const k = e.target.dataset && e.target.dataset.k; const r = A.mem[A.sel]; if (!k || !r || A.view !== 'ed') return; let v = e.target.value; if (e.target.type === 'number') v = v === '' ? 0 : Math.max(0, +v); setP(r, k, v); if (e.target.tagName === 'TEXTAREA') { grow(e.target); if (k.startsWith('fotos.')) e.target.classList.toggle('miss', !v.trim()) } dirty(); live(); save() });
document.addEventListener('change', e => { if ((e.target.id === 'inCam' || e.target.id === 'inGal') && e.target.files.length) { addFotos([...e.target.files]); e.target.value = ''; return } const k = e.target.dataset && e.target.dataset.k; if (k === 'data' || k === 'n') { save(true); editor() } });
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') { clearTimeout(svT); save(true) } else cxSync() });
setInterval(() => { if (document.visibilityState === 'visible') cxSync() }, 90000);
const netUp = () => { $('#net').classList.toggle('off', !navigator.onLine); $('#net').title = navigator.onLine ? 'Online' : 'Sem internet — tudo fica salvo no aparelho' };
addEventListener('online', () => { netUp(); cxSync() }); addEventListener('offline', netUp);
addEventListener('beforeinstallprompt', e => { e.preventDefault(); A.inst = e; $('#bInst').classList.remove('hide') });

/* ---------- início ---------- */
(async () => {
  netUp();
  if ('serviceWorker' in navigator) {
    try {
      const reg = await navigator.serviceWorker.register('sw.js'); A.reg = reg;
      const show = () => $('#bUpd').classList.remove('hide');
      if (reg.waiting && navigator.serviceWorker.controller) show();
      reg.addEventListener('updatefound', () => { const w = reg.installing; w && w.addEventListener('statechange', () => { if (w.state === 'installed' && navigator.serviceWorker.controller) show() }) });
      let rl = false; navigator.serviceWorker.addEventListener('controllerchange', () => { if (rl) return; rl = true; location.reload() });
      setInterval(() => reg.update().catch(() => { }), 30 * 60 * 1000);
    } catch (e) { }
  }
  try { navigator.storage && navigator.storage.persist && navigator.storage.persist() } catch (e) { }
  DB = await idb();
  await loadObras(); await loadUsers();
  A.sess = await kvGet('sessao');
  if (A.sess && A.users && !A.users[A.sess.lid]) { A.sess = null; await tx('kv', 'readwrite', s => s.delete('sessao')); showLogin('Seu acesso foi alterado ou removido. Entre de novo ou fale com o administrador.') }
  else if (A.sess && A.users && A.users[A.sess.lid].blob !== A.sess.blob) { A.sess = null; await tx('kv', 'readwrite', s => s.delete('sessao')); showLogin('Sua senha ou suas obras foram atualizadas pelo administrador. Entre com a senha nova.') }
  else if (!A.sess) showLogin();
  else await afterLogin();
  if (!DB) { const w = document.createElement('div'); w.className = 'warn'; w.textContent = 'Este navegador não permite guardar rascunhos: envie o RDO antes de fechar o app.'; $('#app').prepend(w) }
  if (location.hash === '#rdo' && A.view !== 'ed') history.replaceState(null, '', location.pathname);
})();
