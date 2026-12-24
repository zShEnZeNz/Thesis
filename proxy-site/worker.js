// Thesis Proxy: a small Cloudflare Worker relay for Scramjet.
// The Bare v3 handler is adapted from Infrared (https://github.com/akku1139/Infrared, AGPL-3.0).
// It speaks the TompHTTP Bare v3 protocol for HTTP and WebSocket requests.

const FORBIDDEN_SEND = new Set([
  'connection',
  'content-length',
  'transfer-encoding',
  'host',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'upgrade'
]);

const FORBIDDEN_FORWARD = new Set([
  'connection',
  'transfer-encoding',
  'host',
  'origin',
  'referer',
  'x-bare-url',
  'x-bare-headers'
]);

const FORBIDDEN_PASS = new Set([
  'vary',
  'connection',
  'transfer-encoding',
  'access-control-allow-headers',
  'access-control-allow-methods',
  'access-control-allow-expose-headers',
  'access-control-max-age',
  'access-control-request-headers',
  'access-control-request-method'
]);

const DEFAULT_FORWARD = ['accept-encoding', 'accept-language'];
const DEFAULT_PASS = ['content-encoding', 'content-length', 'last-modified', 'content-range', 'accept-ranges'];
const CACHE_FORWARD = ['if-modified-since', 'if-none-match', 'cache-control'];
const CACHE_PASS = ['cache-control', 'etag'];
const NULL_BODY_STATUS = new Set([101, 204, 205, 304]);
const MAX_BARE_HEADER = 3072;

function baseResponse(body, init) {
  const response = new Response(body, init);
  response.headers.set('x-robots-tag', 'noindex, nofollow');
  response.headers.set('cache-control', 'no-store');
  response.headers.set('access-control-allow-headers', '*');
  response.headers.set('access-control-allow-origin', '*');
  response.headers.set('access-control-allow-methods', '*');
  response.headers.set('access-control-expose-headers', '*');
  response.headers.set('access-control-max-age', '7200');
  return response;
}

function json(value, status = 200, extra) {
  return baseResponse(JSON.stringify(value), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...(extra || {}) }
  });
}

function fail(message, status = 500, code = 'UNKNOWN') {
  return json({ code, id: 'error.' + code.toLowerCase(), message: String(message || 'Proxy error') }, status);
}

function blockedHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host === 'metadata.google.internal') return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const p = host.split('.').map(Number);
    if (p.some((n) => n < 0 || n > 255)) return true;
    if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
  }
  if (host === '::1' || host === '::' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:')) return true;
  return false;
}

function normalizeHeaderJson(value) {
  if (typeof value !== 'string') return {};
  try {
    const parsed = JSON.parse(value);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out = {};
    for (const [key, entry] of Object.entries(parsed)) {
      if (typeof entry === 'string' || (Array.isArray(entry) && entry.every((v) => typeof v === 'string'))) out[key] = entry;
    }
    return out;
  } catch (err) {
    return {};
  }
}

function readBareHeaderChunks(headers) {
  const chunks = [];
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (lower.startsWith('x-bare-headers-')) {
      const index = parseInt(lower.slice('x-bare-headers-'.length), 10);
      if (Number.isFinite(index)) chunks[index] = value.startsWith(';') ? value.slice(1) : value;
    }
  }
  if (chunks.length) return chunks.join('');
  return headers.get('x-bare-headers');
}

function splitBareHeader(headers, value) {
  if (value.length <= MAX_BARE_HEADER) {
    headers.set('x-bare-headers', value);
    return;
  }
  headers.delete('x-bare-headers');
  let index = 0;
  for (let i = 0; i < value.length; i += MAX_BARE_HEADER) {
    headers.set('x-bare-headers-' + index, ';' + value.slice(i, i + MAX_BARE_HEADER));
    index += 1;
  }
}

function readHeaders(request) {
  const sendHeaders = Object.create(null);
  const passHeaders = [...DEFAULT_PASS];
  const passStatus = [];
  const forwardHeaders = [...DEFAULT_FORWARD];
  const search = new URL(request.url).searchParams;
  if (search.has('cache')) {
    passHeaders.push(...CACHE_PASS);
    passStatus.push(304);
    forwardHeaders.push(...CACHE_FORWARD);
  }

  const rawUrl = request.headers.get('x-bare-url');
  if (!rawUrl) throw new Error('Missing X-Bare-URL header');
  let remote;
  try {
    remote = new URL(rawUrl);
  } catch (err) {
    throw new Error('Invalid X-Bare-URL header');
  }
  if (remote.protocol !== 'http:' && remote.protocol !== 'https:') throw new Error('Only http and https URLs are supported');
  if (blockedHost(remote.hostname)) throw new Error('This host is not allowed');

  const rawHeaders = readBareHeaderChunks(request.headers);
  if (rawHeaders === null) throw new Error('Missing X-Bare-Headers header');
  const parsed = normalizeHeaderJson(rawHeaders);
  for (const [name, value] of Object.entries(parsed)) {
    if (FORBIDDEN_SEND.has(name.toLowerCase())) continue;
    sendHeaders[name] = value;
  }

  const passStatusRaw = request.headers.get('x-bare-pass-status');
  if (passStatusRaw) {
    for (const part of passStatusRaw.split(/,\s*/)) {
      const code = parseInt(part, 10);
      if (Number.isNaN(code)) throw new Error('Invalid status code in X-Bare-Pass-Status');
      passStatus.push(code);
    }
  }

  const passRaw = request.headers.get('x-bare-pass-headers');
  if (passRaw) {
    for (let name of passRaw.split(/,\s*/)) {
      name = name.toLowerCase();
      if (FORBIDDEN_PASS.has(name)) continue;
      passHeaders.push(name);
    }
  }

  const forwardRaw = request.headers.get('x-bare-forward-headers');
  if (forwardRaw) {
    for (let name of forwardRaw.split(/,\s*/)) {
      name = name.toLowerCase();
      if (FORBIDDEN_FORWARD.has(name)) continue;
      forwardHeaders.push(name);
    }
  }

  for (const name of forwardHeaders) {
    if (name.startsWith('x-bare-')) continue;
    const value = request.headers.get(name);
    if (value !== null) sendHeaders[name] = value;
  }

  return { remote, sendHeaders, passHeaders, passStatus, forwardHeaders };
}

function headersFromBare(headers) {
  const result = new Headers();
  for (const [name, value] of Object.entries(headers || {})) {
    if (typeof value === 'string') {
      result.set(name, value);
    } else if (Array.isArray(value)) {
      for (const entry of value) if (typeof entry === 'string') result.append(name, entry);
    }
  }
  return result;
}

async function tunnelRequest(request) {
  const { remote, sendHeaders: bareSendHeaders, passHeaders, passStatus } = readHeaders(request);
  const sendHeaders = headersFromBare(bareSendHeaders);
  const init = {
    method: request.method,
    headers: sendHeaders,
    redirect: 'manual'
  };
  if (request.method !== 'GET' && request.method !== 'HEAD' && request.body) {
    init.body = request.body;
    init.duplex = 'half';
  }

  let response;
  try {
    response = await fetch(remote.toString(), init);
  } catch (err) {
    const message = err && err.message ? err.message : 'Upstream request failed';
    return fail(message, 502, 'BAD_GATEWAY');
  }

  const responseHeaders = new Headers();
  for (const name of passHeaders) {
    const value = response.headers.get(name);
    if (value !== null) responseHeaders.set(name, value);
  }

  const headerObj = {};
  response.headers.forEach((value, key) => { headerObj[key] = value; });
  const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
  if (setCookies.length === 1) headerObj['set-cookie'] = setCookies[0];
  else if (setCookies.length > 1) headerObj['set-cookie'] = setCookies;

  const status = passStatus.includes(response.status) ? response.status : 200;
  if (status !== 304) {
    responseHeaders.set('x-bare-status', String(response.status));
    responseHeaders.set('x-bare-status-text', response.statusText || '');
    splitBareHeader(responseHeaders, JSON.stringify(headerObj));
  }

  const noBody = request.method === 'HEAD' || NULL_BODY_STATUS.has(status);
  return baseResponse(noBody ? null : response.body, { status, headers: responseHeaders });
}

function readConnectMessage(data) {
  if (typeof data !== 'string') throw new Error('First WebSocket message must be text');
  const message = JSON.parse(data);
  if (!message || message.type !== 'connect' || typeof message.remote !== 'string') throw new Error('Invalid connect message');
  if (!Array.isArray(message.protocols) || !message.protocols.every((p) => typeof p === 'string')) throw new Error('Invalid protocols');
  if (!message.headers || typeof message.headers !== 'object' || Array.isArray(message.headers)) throw new Error('Invalid headers');
  const headers = {};
  for (const [name, value] of Object.entries(message.headers)) {
    if (typeof value === 'string' || (Array.isArray(value) && value.every((v) => typeof v === 'string'))) headers[name] = value;
  }
  return {
    remote: message.remote,
    protocols: message.protocols,
    headers,
    forwardHeaders: Array.isArray(message.forwardHeaders) ? message.forwardHeaders.filter((h) => typeof h === 'string') : []
  };
}

async function tunnelSocket(request) {
  const pair = new WebSocketPair();
  const client = pair[0];
  const server = pair[1];
  server.accept();

  const upgradeResponse = new Response(null, { status: 101, webSocket: client });
  upgradeResponse.headers.set('access-control-allow-origin', '*');
  upgradeResponse.headers.set('access-control-allow-headers', '*');

  const waitForConnect = new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error('Timed out waiting for connect message')); }, 10000);
    const cleanup = () => {
      clearTimeout(timer);
      server.removeEventListener('message', onMessage);
      server.removeEventListener('error', onError);
      server.removeEventListener('close', onClose);
    };
    const onMessage = (event) => {
      cleanup();
      try { resolve(readConnectMessage(event.data)); } catch (err) { reject(err); }
    };
    const onError = () => { cleanup(); reject(new Error('Client socket failed')); };
    const onClose = () => { cleanup(); reject(new Error('Client socket closed before connect message')); };
    server.addEventListener('message', onMessage);
    server.addEventListener('error', onError);
    server.addEventListener('close', onClose);
  });

  const setup = waitForConnect.then(async (packet) => {
    let target;
    try { target = new URL(packet.remote); } catch (err) { throw new Error('Invalid WebSocket URL'); }
    if (target.protocol !== 'ws:' && target.protocol !== 'wss:') throw new Error('Only ws and wss URLs are supported');
    if (blockedHost(target.hostname)) throw new Error('This host is not allowed');

    const headers = headersFromBare(packet.headers);
    for (const name of packet.forwardHeaders) {
      const lower = name.toLowerCase();
      if (lower.startsWith('x-bare-') || FORBIDDEN_SEND.has(lower)) continue;
      const value = request.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    for (const name of ['host', 'connection', 'content-length', 'transfer-encoding', 'origin', 'referer']) headers.delete(name);
    headers.set('upgrade', 'websocket');
    if (packet.protocols.length) headers.set('sec-websocket-protocol', packet.protocols.join(', '));

    const fetchUrl = new URL(target.toString());
    fetchUrl.protocol = target.protocol === 'ws:' ? 'http:' : 'https:';
    const remoteResponse = await fetch(fetchUrl.toString(), { headers });
    if (!remoteResponse.webSocket) throw new Error('Remote did not upgrade to a WebSocket');

    const remoteSocket = remoteResponse.webSocket;
    remoteSocket.accept();

    const setCookies = typeof remoteResponse.headers.getSetCookie === 'function' ? remoteResponse.headers.getSetCookie() : [];
    server.send(JSON.stringify({
      type: 'open',
      protocol: remoteSocket.protocol || remoteResponse.headers.get('sec-websocket-protocol') || '',
      setCookies
    }));

    server.addEventListener('message', (event) => {
      if (remoteSocket.readyState === 1) remoteSocket.send(event.data);
    });
    remoteSocket.addEventListener('message', (event) => {
      if (server.readyState === 1) server.send(event.data);
    });
    server.addEventListener('close', (event) => {
      try { if (remoteSocket.readyState === 1) remoteSocket.close(event.code, event.reason); } catch (err) { /* ignore */ }
    });
    remoteSocket.addEventListener('close', (event) => {
      try { if (server.readyState === 1) server.close(event.code, event.reason); } catch (err) { /* ignore */ }
    });
    server.addEventListener('error', () => {
      try { if (remoteSocket.readyState === 1) remoteSocket.close(1011, 'Proxy socket error'); } catch (err) { /* ignore */ }
    });
    remoteSocket.addEventListener('error', () => {
      try { if (server.readyState === 1) server.close(1011, 'Remote socket error'); } catch (err) { /* ignore */ }
    });
  }).catch((err) => {
    try { server.close(1011, err && err.message ? String(err.message).slice(0, 100) : 'Connection failed'); } catch (e) { /* ignore */ }
  });

  // Keep the handshake alive inside the worker.
  void setup;
  return upgradeResponse;
}

async function handleBare(request) {
  if (request.method === 'OPTIONS') return baseResponse(null, { status: 200 });
  const upgrade = (request.headers.get('upgrade') || '').toLowerCase();
  if (upgrade === 'websocket') return tunnelSocket(request);
  try {
    return await tunnelRequest(request);
  } catch (err) {
    const message = err && err.message ? err.message : 'Bare request failed';
    return fail(message, 400, 'BAD_REQUEST');
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'OPTIONS' && path.startsWith('/bare')) return baseResponse(null, { status: 200 });

    if (path === '/health') {
      return json({ ok: true, service: 'thesis-proxy', time: new Date().toISOString() });
    }

    if (path === '/bare' || path === '/bare/') {
      return json({
        versions: ['v3'],
        language: 'Cloudflare',
        project: {
          name: 'thesis-proxy',
          description: 'Small Bare relay for Thesis Proxy (Scramjet)',
          version: '1.0.0'
        }
      });
    }

    if (path === '/bare/v3' || path === '/bare/v3/') {
      return handleBare(request);
    }

    // Nested frames that the service worker does not control still request
    // Scramjet's virtual WASM script under the frame prefix. Serve it statically.
    if ((request.method === 'GET' || request.method === 'HEAD') && path.indexOf('/~/sj/') === 0 && path.endsWith('/scramjet.wasm.js') && env && env.ASSETS) {
      const wasmScript = new URL('/scramjet/scramjet.wasm.js', url);
      return env.ASSETS.fetch(new Request(wasmScript.toString(), { method: request.method }));
    }

    if (!env || !env.ASSETS) return fail('Static assets are not available.', 500, 'NO_ASSETS');

    return env.ASSETS.fetch(request);
  }
};
