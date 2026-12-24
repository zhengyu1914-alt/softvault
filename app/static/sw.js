/* SoftVault PWA service worker：只缓存静态壳，绝不缓存 API/下载数据 */
const CACHE = "softvault-shell-v1.6.8";
const SHELL = ["/", "/index.html", "/logo.svg", "/favicon.svg",
               "/icon-192.png", "/apple-touch-icon.png",
               "/manifest.webmanifest"];
self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL))
    .then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  // API、下载、分享链接一律走网络，不缓存
  if (e.request.method !== "GET" || url.pathname.startsWith("/api/")
      || url.pathname.startsWith("/share/")) return;
  if (SHELL.includes(url.pathname)) {
    e.respondWith(fetch(e.request).then(resp => {
      const copy = resp.clone();
      caches.open(CACHE).then(c => c.put(e.request, copy));
      return resp;
    }).catch(() => caches.match(e.request)));
  }
});
