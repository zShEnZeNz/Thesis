(function () {
  'use strict';

  // Encode the target address with base64url. Proxy URLs then do not show the
  // site name (for example "tiktok.com") to network filters. scramjet.js has
  // five small edits so the $io and $rfs query-param URL values use this codec
  // (encode in rewrite/redirect, decode in the request parser). Keep them if
  // you update scramjet.js.
  function codecEncode(value) {
    if (!value) return value;
    var bytes = new TextEncoder().encode(String(value));
    var binary = '';
    for (var i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function codecDecode(value) {
    if (!value) return value;
    var text = String(value).replace(/-/g, '+').replace(/_/g, '/');
    while (text.length % 4) text += '=';
    var binary = atob(text);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }

  var toolbar = document.getElementById('toolbar');
  var welcome = document.getElementById('welcome');
  var frameEl = document.getElementById('proxy-frame');
  var homeForm = document.getElementById('homeForm');
  var homeInput = document.getElementById('homeInput');
  var homeGo = document.getElementById('homeGo');
  var proxyForm = document.getElementById('proxyForm');
  var urlInput = document.getElementById('urlInput');
  var goButton = document.getElementById('goButton');
  var backButton = document.getElementById('backButton');
  var statusNode = document.getElementById('status');
  var controllerPromise = null;
  var controller = null;
  var frame = null;
  var currentControllerUrl = '';
  var currentTarget = '';
  var lastTitle = '';
  var embedded = false;
  try { embedded = window.parent && window.parent !== window; } catch (err) { embedded = true; }
  var loadKey = '';
  try { loadKey = new URLSearchParams(window.location.search).get('k') || ''; } catch (err) { loadKey = ''; }

  function setStatus(text, isError) {
    if (!statusNode) return;
    statusNode.textContent = text;
    statusNode.classList.toggle('is-error', Boolean(isError));
  }

  function notifyParent(type, detail) {
    try {
      if (embedded) window.parent.postMessage({ source: 'thesis-proxy', type: type, detail: detail || '', k: loadKey }, '*');
    } catch (err) { /* ignore */ }
  }

  function normalizeTarget(value) {
    var text = String(value || '').trim();
    if (!text) return '';
    if (/^https?:\/\//i.test(text)) {
      try { return new URL(text).href; } catch (err) { return ''; }
    }
    if (/^\/\//.test(text)) {
      try { return new URL('https:' + text).href; } catch (err) { return ''; }
    }
    if (/^[\w-]+(\.[\w-]+)+(:\d+)?(\/.*)?$/i.test(text)) {
      try { return new URL('https://' + text).href; } catch (err) { return ''; }
    }
    return 'https://lite.duckduckgo.com/lite/?q=' + encodeURIComponent(text);
  }

  function waitForActive(registration) {
    if (registration.active) return Promise.resolve(registration.active);
    return new Promise(function (resolve, reject) {
      var worker = registration.installing || registration.waiting;
      if (!worker) {
        navigator.serviceWorker.ready.then(function (reg) { resolve(reg.active); }, reject);
        return;
      }
      var timer = setTimeout(function () {
        navigator.serviceWorker.ready.then(function (reg) { resolve(reg.active); }, reject);
      }, 10000);
      worker.addEventListener('statechange', function () {
        if (worker.state === 'activated') {
          clearTimeout(timer);
          resolve(worker);
        } else if (worker.state === 'redundant') {
          clearTimeout(timer);
          reject(new Error('The service worker could not start in this browser.'));
        }
      });
    });
  }

  function setupController() {
    if (controllerPromise) return controllerPromise;
    controllerPromise = (async function () {
      if (!('serviceWorker' in navigator)) {
        throw new Error('This browser does not support service workers. Use a modern browser.');
      }
      if (!window.isSecureContext) {
        throw new Error('This page must load over HTTPS for the proxy to work.');
      }
      if (!window.$scramjetController || !window.$scramjet) {
        throw new Error('The proxy scripts did not load. Reload the page.');
      }
      var registration = await navigator.serviceWorker.register('/scramjet-sw.js', { scope: '/', updateViaCache: 'none' });
      var worker = await waitForActive(registration);
      await navigator.serviceWorker.ready;

      var cfg = window.$scramjetController.config;
      cfg.prefix = '/~/sj/';
      cfg.scramjetPath = '/scramjet/scramjet.js';
      cfg.wasmPath = '/scramjet/scramjet.wasm';
      cfg.injectPath = '/controller/controller.inject.js';
      cfg.codec = { encode: codecEncode, decode: codecDecode };

      var transport = new window.ThesisBareTransport('/bare/v3/');
      if (transport.init) await transport.init();
      var ctl = new window.$scramjetController.Controller({
        serviceworker: worker,
        transport: transport,
        scramjetConfig: {
          flags: {
            sourcemaps: false
          }
        }
      });
      await ctl.wait();
      controller = ctl;
      return ctl;
    })().catch(function (err) {
      controllerPromise = null;
      throw err;
    });
    return controllerPromise;
  }

  function updateQuery(target) {
    try {
      var next = target ? '/?d=' + codecEncode(target) : '/';
      if (window.location.pathname + window.location.search !== next) history.replaceState(null, '', next);
    } catch (err) { /* ignore */ }
  }

  function showFrame() {
    document.body.classList.add('has-frame');
    if (embedded) {
      toolbar.hidden = true;
      welcome.hidden = true;
    } else {
      toolbar.hidden = false;
      welcome.hidden = true;
    }
    frameEl.hidden = false;
  }

  function openTarget(target) {
    if (!target) {
      setStatus('Type a web address, for example youtube.com.', true);
      return;
    }
    currentTarget = target;
    lastTitle = '';
    if (homeInput) homeInput.value = target;
    if (urlInput) urlInput.value = target;
    setStatus('Opening ' + target + '…', false);
    notifyParent('opening', target);
    setupController().then(function (ctl) {
      if (!frame) {
        frame = ctl.createFrame(frameEl, {});
        currentControllerUrl = new URL(frame.prefix, window.location.href).href;
        startWatchingUrl();
      }
      showFrame();
      frame.go(target);
      updateQuery(target);
      notifyParent('opened', target);
    }).catch(function (err) {
      var message = err && err.message ? err.message : 'The proxy could not start.';
      setStatus(message, true);
      notifyParent('error', message);
    });
  }

  function cleanTargetUrl(value) {
    try {
      var u = new URL(value);
      ['$io', '$rfs', '$rfp'].forEach(function (key) { u.searchParams.delete(key); });
      return u.href;
    } catch (err) { return value; }
  }

  function notifyTitle() {
    var title = '';
    try {
      var doc = frameEl.contentDocument;
      if (doc && doc.title) title = String(doc.title).slice(0, 120);
    } catch (err) { /* cross-origin while navigating */ }
    if (title && title !== lastTitle) {
      lastTitle = title;
      notifyParent('title', title);
    }
  }

  function watchStep() {
    if (!frame || !frameEl.contentWindow) return;
    try {
      var href = frameEl.contentWindow.location.href;
      if (!href || href.indexOf(currentControllerUrl) !== 0) return;
      var rest = href.slice(currentControllerUrl.length);
      var hash = '';
      var hashAt = rest.indexOf('#');
      if (hashAt >= 0) { hash = rest.slice(hashAt + 1); rest = rest.slice(0, hashAt); }
      var queryAt = rest.indexOf('?');
      if (queryAt >= 0) rest = rest.slice(0, queryAt);
      if (!rest) return;
      var decoded = codecDecode(rest);
      if (hash) { try { decoded += '#' + codecDecode(hash); } catch (err) { /* ignore */ } }
      if (/^https?:\/\//i.test(decoded)) {
        var clean = cleanTargetUrl(decoded);
        if (clean !== currentTarget) {
          currentTarget = clean;
          if (urlInput) urlInput.value = clean;
          notifyParent('url', clean);
        }
        notifyTitle();
      }
    } catch (err) { /* cross-origin while navigating */ }
  }

  function startWatchingUrl() {
    window.setInterval(watchStep, 900);
    frameEl.addEventListener('load', function () {
      window.setTimeout(function () { watchStep(); notifyTitle(); }, 100);
      notifyParent('loaded', currentTarget);
    });
  }

  function submitFrom(value) {
    var target = normalizeTarget(value);
    if (!target) {
      setStatus('Type a web address, for example youtube.com.', true);
      notifyParent('error', 'Type a web address.');
      return;
    }
    openTarget(target);
  }

  homeForm.addEventListener('submit', function (event) {
    event.preventDefault();
    submitFrom(homeInput.value);
  });

  proxyForm.addEventListener('submit', function (event) {
    event.preventDefault();
    submitFrom(urlInput.value);
  });

  Array.prototype.forEach.call(document.querySelectorAll('.example'), function (el) {
    el.addEventListener('click', function () {
      homeInput.value = el.getAttribute('data-url');
      submitFrom(homeInput.value);
    });
  });

  backButton.addEventListener('click', function () {
    if (frame) {
      try { frame.back(); } catch (err) { /* ignore */ }
    }
  });

  frameEl.addEventListener('error', function () {
    setStatus('The page could not load inside the proxy.', true);
  });

  if (embedded) document.body.classList.add('embedded');

  setupController().then(function () {
    setStatus('Proxy ready. Type a web address to start.', false);
    notifyParent('ready', '');
  }).catch(function (err) {
    var message = err && err.message ? err.message : 'The proxy could not start.';
    setStatus(message, true);
    notifyParent('error', message);
  });

  var query = new URLSearchParams(window.location.search);
  var linkToken = query.get('d') || '';
  var linkTarget = '';
  if (linkToken) {
    try { linkTarget = codecDecode(linkToken); } catch (err) { linkTarget = ''; }
  }
  var wanted = normalizeTarget(linkTarget || query.get('url') || query.get('u') || '');
  if (wanted) {
    if (homeInput) homeInput.value = wanted;
    openTarget(wanted);
  }

  window.addEventListener('message', function (event) {
    var data = event.data;
    if (!data || data.source !== 'thesis') return;
    if (data.type === 'navigate') {
      var target = normalizeTarget(data.url || '');
      if (target) openTarget(target);
    } else if (data.type === 'back' && frame) {
      try { frame.back(); } catch (err) { /* ignore */ }
    } else if (data.type === 'reload' && frame) {
      try { frame.reload(); } catch (err) { /* ignore */ }
    }
  });
})();
