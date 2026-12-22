/* Service worker do app RDO: funciona sem internet e se atualiza sozinho */
const VER = 'rdo-app-1.2.0';
const SHELL = ['./', 'index.html', 'app.js', 'manifest.webmanifest', 'icons/icon-192.png', 'icons/icon-512.png', 'icons/icon-180.png'];
const IMG = 'rdo-fotos-v1';
self.addEventListener('install', e => { e.waitUntil(caches.open(VER).then(c => c.addAll(SHELL))) });
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== VER && k !== IMG && k !== 'rdo-dados').map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('message', e => { if (e.data === 'skip') self.skipWaiting() });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  const p = u.pathname;
  // fotos do histórico: do cache primeiro (guardadas quando vistas)
  if (/\/obras\/[^/]+\/p\/[^/]+\.enc$/.test(p)) {
    e.respondWith(caches.open(IMG).then(async c => { const m = await c.match(e.request); const net = fetch(e.request).then(r => { if (r.ok) c.put(e.request, r.clone()); return r }); if (m) { e.waitUntil(net.catch(() => { })); return m } return net }));
    return;
  }
  // dados das obras: rede primeiro (sempre o mais novo), cache se estiver sem internet
  if (/\/obras\//.test(p) || /\/users\.json$/.test(p)) {
    e.respondWith(fetch(e.request).then(r => { if (r.ok) { const cl = r.clone(); caches.open('rdo-dados').then(c => c.put(e.request, cl)) } return r }).catch(() => caches.open('rdo-dados').then(c => c.match(e.request, { ignoreSearch: true })).then(m => m || Response.error())));
    return;
  }
  // app: cache primeiro
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then(m => m || fetch(e.request).then(r => { return r }).catch(() => caches.match('index.html'))));
});
