importScripts("/scram/scramjet.all.js");

const { ScramjetServiceWorker } = $scramjetLoadWorker();
const scramjet = new ScramjetServiceWorker();
const CACHE_NAME = "alt-web-offline-v3";
const CORE_ASSETS = [
	"/offline.html",
	"/messages/splashes.js",
	"/games/manifest.json"
];

self.addEventListener("install", event => {
	event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(CORE_ASSETS)));
	self.skipWaiting();
});

self.addEventListener("activate", event => {
	event.waitUntil(
		caches.keys()
			.then(keys => Promise.all(keys.filter(key => key !== CACHE_NAME).map(key => caches.delete(key))))
			.then(() => self.clients.claim())
	);
});

self.addEventListener("fetch", event => {
	event.respondWith((async () => {
		const requestUrl = new URL(event.request.url);
		if (requestUrl.origin === self.location.origin && requestUrl.pathname.startsWith("/api/")) {
			return fetch(event.request);
		}
		await scramjet.loadConfig();
		if (scramjet.route(event)) return scramjet.fetch(event);
		if (event.request.method !== "GET") return fetch(event.request);

		try {
			return await fetch(event.request);
		} catch (error) {
			const cached = await caches.match(event.request);
			if (cached) return cached;
			if (event.request.mode === "navigate") {
				const offlinePage = await caches.match("/offline.html");
				if (offlinePage) return offlinePage;
			}
			throw error;
		}
	})());
});
