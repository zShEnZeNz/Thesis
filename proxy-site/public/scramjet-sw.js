/*global $scramjetController*/

importScripts('/adblock.js', '/controller/controller.sw.js');

var ROUTE_PREFIX = '/~/sj/';
var WAKE_GAP = 500;
var lastWake = 0;

self.addEventListener('install', function () {
  self.skipWaiting();
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

function isRouteUrl(value) {
  try {
    return new URL(value).pathname.indexOf(ROUTE_PREFIX) === 0;
  } catch (err) {
    return false;
  }
}

function delay(ms) {
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

function decodeTarget(value) {
  try {
    var text = String(value).replace(/-/g, '+').replace(/_/g, '/');
    while (text.length % 4) text += '=';
    var binary = atob(text);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  } catch (err) {
    return '';
  }
}

function proxiedHost(value) {
  try {
    var url = new URL(value);
    if (url.pathname.indexOf(ROUTE_PREFIX) !== 0) return '';
    var rest = url.pathname.slice(ROUTE_PREFIX.length);
    var cut = rest.lastIndexOf('/');
    var target = decodeTarget(rest.slice(cut + 1));
    if (!target) return '';
    var parsed = new URL(target);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.hostname;
  } catch (err) {
    return '';
  }
}

function blockedReply(request) {
  if (request.destination === 'script') {
    return new Response('', {
      status: 200,
      headers: { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store' }
    });
  }
  if (request.destination === 'style') {
    return new Response('', {
      status: 200,
      headers: { 'content-type': 'text/css; charset=utf-8', 'cache-control': 'no-store' }
    });
  }
  return new Response(null, { status: 204, statusText: 'No Content' });
}

// Send at most one revive message per WAKE_GAP. All waiting requests share it.
function wakeControllers() {
  var now = Date.now();
  if (now - lastWake < WAKE_GAP) return;
  lastWake = now;
  self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (list) {
    for (var i = 0; i < list.length; i++) {
      try { list[i].postMessage({ $controller$swrevive: {} }); } catch (err) { /* ignore */ }
    }
  }).catch(function () { /* ignore */ });
}

// A stopped service worker loses its list of controllers. Ask open pages to
// register again and hold the request until routing works. This keeps games
// and other pages that load data after a long pause from failing.
async function routeWithRevive(event) {
  for (var attempt = 0; attempt < 40; attempt++) {
    if ($scramjetController.shouldRoute(event)) return $scramjetController.route(event);
    if (attempt % 12 === 0) wakeControllers();
    await delay(50);
  }
  return new Response('The proxy is reconnecting. Reload the page.', {
    status: 503,
    headers: { 'content-type': 'text/plain; charset=utf-8' }
  });
}

self.addEventListener('fetch', function (event) {
  if (typeof $scramjetController === 'undefined') return;
  var host = proxiedHost(event.request.url);
  if (host && self.ThesisAds && self.ThesisAds.isBlockedHost(host)) {
    event.respondWith(blockedReply(event.request));
    return;
  }
  if ($scramjetController.shouldRoute(event)) {
    event.respondWith($scramjetController.route(event));
  } else if (isRouteUrl(event.request.url)) {
    event.respondWith(routeWithRevive(event));
  }
});
