// rexmail's service worker: shows new-mail notifications and opens the
// message when one is clicked. It caches nothing; the pages always come
// from the server.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }
  let title = "New mail";
  let body = "";
  let url = "/mail";
  if (data.test) {
    title = "Notifications are on";
    body = "New mail in your inbox will show up like this.";
  } else {
    // Without a sender and subject the person asked to keep them off
    // the lock screen.
    if (data.from) title = data.from;
    if (data.subject !== undefined) body = data.subject || "(no subject)";
    if (Number.isInteger(data.mailbox_id) && Number.isInteger(data.uid)) {
      url = `/mail/${data.mailbox_id}/${data.uid}`;
    }
  }
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      icon: "/icon-192.png",
      badge: "/badge-96.png",
      // One notification per message, even if it is sent twice.
      tag: data.test ? "test" : url,
      data: { url },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = new URL(event.notification.data?.url || "/mail", self.location.origin);
  // Only ever this server's own pages.
  if (url.origin !== self.location.origin) return;
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      for (const w of windows) {
        if (new URL(w.url).origin !== self.location.origin) continue;
        await w.focus();
        // The page moves there itself, without loading again.
        w.postMessage({ type: "open", url: url.pathname });
        return;
      }
      await self.clients.openWindow(url.href);
    })(),
  );
});
