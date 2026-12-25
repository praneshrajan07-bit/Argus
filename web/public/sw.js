// Keeps the page and the checker on this device, so that both open again without a network. It never sees a report: files
// people open are read by the page itself and are not requests. Only this site's own files are kept.

const PAGE = "argus-page-v1";
const ENGINE = "argus-engine-v1";

self.addEventListener("install", (event) => {
  event.waitUntil(keepPage().then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

/** The page and the files it names. */
async function keepPage() {
  const cache = await caches.open(PAGE);
  const page = await fetch("/", { cache: "no-store" });
  if (!page.ok) return page;
  const html = await page.clone().text();
  const named = [...html.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g)].map((m) => m[1]);
  for (const path of named) if (!(await cache.match(path))) await cache.add(path);
  await cache.put("/", page.clone());
  await cache.put("/engine/current.json", await fetch("/engine/current.json", { cache: "no-store" })).catch(() => {});
  for (const kept of await cache.keys()) {
    const path = new URL(kept.url).pathname;
    if (path.startsWith("/assets/") && !named.includes(path)) await cache.delete(kept); // an older version of the page
  }
  return page;
}

async function newestOrKept(path, ask) {
  try {
    return await Promise.race([ask(), new Promise((_, late) => setTimeout(late, 4000))]);
  } catch {
    return (await (await caches.open(PAGE)).match(path)) ?? Response.error();
  }
}

async function keptOrFetched(request, name) {
  const cache = await caches.open(name);
  const kept = await cache.match(request.url);
  if (kept) return kept;
  const response = await fetch(request);
  if (response.ok && response.type === "basic") {
    await cache.put(request.url, response.clone()).catch(() => {}); // a full disk is no reason to stop
    if (name === ENGINE) await forgetOlder(cache, new URL(request.url).pathname.split("/")[2]);
  }
  return response;
}

async function forgetOlder(cache, version) {
  for (const kept of await cache.keys()) if (new URL(kept.url).pathname.split("/")[2] !== version) await cache.delete(kept);
}

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin) return;
  if (request.mode === "navigate" && url.pathname === "/") event.respondWith(newestOrKept("/", keepPage));
  else if (url.pathname === "/engine/current.json") event.respondWith(newestOrKept(url.pathname, () => fetch(request, { cache: "no-store" })));
  else if (/^\/engine\/[0-9a-f]{16}\//.test(url.pathname)) event.respondWith(keptOrFetched(request, ENGINE));
  else if (url.pathname.startsWith("/assets/")) event.respondWith(keptOrFetched(request, PAGE));
});
