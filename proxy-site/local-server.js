'use strict';

// Thesis Proxy local relay. Serves the proxy site and relays target requests
// directly from this computer. Uses built-in Node modules and the system curl.

const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const dns = require('dns').promises;
const net = require('net');

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 8766;
const RELAY_PORTS = Number(process.env.RELAY_PORTS) || 8;
const PUBLIC_DIR = path.join(__dirname, 'public');
const CURL_BIN = process.env.CURL_BIN || 'curl';
const MAX_BARE_HEADER = 3072;
const MAX_CURL = Number(process.env.CURL_CONCURRENCY) || RELAY_PORTS * 6;
const CURL_TIMEOUT_SECONDS = '180';
const DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
const NULL_BODY = new Set([101, 204, 205, 304]);

const FORBIDDEN_SEND = new Set([
  'connection',
  'content-length',
  'transfer-encoding',
  'host',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'upgrade',
  'accept-encoding'
]);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8'
};

function applyCors(req, res) {
  const hostHeader = String(req.headers.host || '').toLowerCase();
  const hostMatch = /^(127\.0\.0\.1|localhost)(?::(\d+))?$/.exec(hostHeader);
  if (!hostMatch) return false;
  const hostPort = hostMatch[2] ? Number(hostMatch[2]) : 80;
  if (hostPort < PORT || hostPort >= PORT + RELAY_PORTS) return false;
  const origin = req.headers.origin;
  if (origin !== undefined) {
    let originUrl;
    try {
      originUrl = new URL(origin);
    } catch (err) {
      return false;
    }
    if (originUrl.protocol !== 'http:') return false;
    if (originUrl.hostname !== '127.0.0.1' && originUrl.hostname !== 'localhost') return false;
    const originPort = originUrl.port ? Number(originUrl.port) : 80;
    if (originPort < PORT || originPort >= PORT + RELAY_PORTS) return false;
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  } else {
    res.setHeader('Access-Control-Allow-Origin', '*');
  }
  res.setHeader('Access-Control-Allow-Headers', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Expose-Headers', '*');
  res.setHeader('Access-Control-Max-Age', '7200');
  return true;
}

let activeCurl = 0;
const curlWaiters = [];

function acquireCurl() {
  if (activeCurl < MAX_CURL) {
    activeCurl += 1;
    return Promise.resolve();
  }
  return new Promise((resolve) => curlWaiters.push(resolve));
}

function releaseCurl() {
  const next = curlWaiters.shift();
  if (next) {
    next();
    return;
  }
  activeCurl = Math.max(0, activeCurl - 1);
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body)
  });
  res.end(body);
}

function stripBrackets(hostname) {
  return String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
}

function parseIPv4(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return null;
  const parts = match.slice(1).map(Number);
  if (parts.some((n) => n > 255)) return null;
  return parts;
}

function ipv4Blocked(parts) {
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIPv6(hostText) {
  let text = String(hostText || '').toLowerCase();
  if (!text || text.includes('%')) return null;
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    if (lastColon < 0) return null;
    const v4 = parseIPv4(text.slice(lastColon + 1));
    if (!v4) return null;
    text = text.slice(0, lastColon + 1) + (((v4[0] << 8) | v4[1]).toString(16)) + ':' + (((v4[2] << 8) | v4[3]).toString(16));
  }
  if (text.indexOf(':::') >= 0) return null;
  const doubleColons = text.split('::').length - 1;
  if (doubleColons > 1) return null;
  const parts = text.split('::');
  const parseGroups = (part) => {
    if (part === '') return [];
    const groups = part.split(':');
    const out = [];
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      out.push(parseInt(group, 16));
    }
    return out;
  };
  const head = parseGroups(parts[0]);
  const tail = parts.length === 2 ? parseGroups(parts[1]) : null;
  if (head === null || (parts.length === 2 && tail === null)) return null;
  let words;
  if (parts.length === 2) {
    const zeros = 8 - head.length - tail.length;
    if (zeros < 1) return null;
    words = head.concat(new Array(zeros).fill(0), tail);
  } else {
    if (head.length !== 8) return null;
    words = head;
  }
  return words;
}

function ipv6Blocked(words) {
  if (words.every((w) => w === 0)) return true;
  if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0) return true;
  if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0xffff && words[5] === 0) return true;
  if (words[0] === 0x64 && words[1] === 0xff9b) {
    const v4 = [(words[6] >> 8) & 255, words[6] & 255, (words[7] >> 8) & 255, words[7] & 255];
    if (ipv4Blocked(v4)) return true;
  }
  if (words[0] === 0x2002) {
    const v4 = [(words[1] >> 8) & 255, words[1] & 255, (words[2] >> 8) & 255, words[2] & 255];
    if (ipv4Blocked(v4)) return true;
  }
  if ((words[0] & 0xffc0) === 0xfe80) return true;
  if ((words[0] & 0xffc0) === 0xfec0) return true;
  if ((words[0] & 0xfe00) === 0xfc00) return true;
  if ((words[0] & 0xff00) === 0xff00) return true;
  if (words[0] === 0x2001 && words[1] === 0x0db8) return true;
  return false;
}

function blockedHost(hostname) {
  const host = stripBrackets(hostname);
  if (!host) return true;
  if (net.isIPv6(host)) {
    const words = parseIPv6(host);
    if (!words) return true;
    return ipv6Blocked(words);
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const parts = parseIPv4(host);
    if (!parts) return true;
    return ipv4Blocked(parts);
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (!host.includes('.')) return true;
  return false;
}

const dnsCache = new Map();

async function validateRemoteHost(hostname) {
  if (blockedHost(hostname)) throw new Error('This host is not allowed');
  const host = stripBrackets(hostname);
  if (net.isIP(host)) return;
  const now = Date.now();
  const cached = dnsCache.get(host);
  if (cached && cached.until > now) return;
  let addresses;
  try {
    addresses = await dns.lookup(host, { all: true });
  } catch (err) {
    throw new Error('Could not resolve host');
  }
  if (!addresses.length) throw new Error('Could not resolve host');
  for (const entry of addresses) {
    if (blockedHost(entry.address)) throw new Error('This host is not allowed');
  }
  if (dnsCache.size > 500) dnsCache.clear();
  dnsCache.set(host, { until: now + 60000 });
}

function readBareProtocolHeaders(headers) {
  const chunks = [];
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (!lower.startsWith('x-bare-headers-')) continue;
    const index = parseInt(lower.slice('x-bare-headers-'.length), 10);
    if (Number.isFinite(index)) chunks[index] = value.startsWith(';') ? value.slice(1) : value;
  }
  if (chunks.length) return chunks.join('');
  return headers['x-bare-headers'];
}

function readBare(req, searchParams) {
  const queryMode = !req.headers['x-bare-url'] && searchParams && searchParams.has('u');
  const rawUrl = queryMode ? searchParams.get('u') : req.headers['x-bare-url'];
  if (!rawUrl) throw new Error('Missing X-Bare-URL header');
  let remote;
  try {
    remote = new URL(rawUrl);
  } catch (err) {
    throw new Error('Invalid X-Bare-URL header');
  }
  if (remote.protocol !== 'http:' && remote.protocol !== 'https:') throw new Error('Only http and https URLs are supported');
  if (blockedHost(remote.hostname)) throw new Error('This host is not allowed');

  const rawHeaders = queryMode ? (searchParams.get('h') || '') : readBareProtocolHeaders(req.headers);
  let parsed = {};
  if (rawHeaders) {
    try {
      const value = JSON.parse(rawHeaders);
      if (value && typeof value === 'object' && !Array.isArray(value)) parsed = value;
    } catch (err) {
      parsed = {};
    }
  }

  const headers = new Headers();
  for (const [name, value] of Object.entries(parsed)) {
    const lower = name.toLowerCase();
    if (FORBIDDEN_SEND.has(lower) || lower.startsWith('x-bare-')) continue;
    if (typeof value === 'string') headers.set(name, value);
    else if (Array.isArray(value)) {
      for (const entry of value) if (typeof entry === 'string') headers.append(name, entry);
    }
  }
  if (req.headers['accept-language'] && !headers.has('accept-language')) headers.set('accept-language', req.headers['accept-language']);
  return { remote, headers };
}

function setBareHeaders(headers, value) {
  if (value.length <= MAX_BARE_HEADER) {
    headers['x-bare-headers'] = value;
    return;
  }
  let index = 0;
  for (let i = 0; i < value.length; i += MAX_BARE_HEADER) {
    headers['x-bare-headers-' + index] = ';' + value.slice(i, i + MAX_BARE_HEADER);
    index += 1;
  }
}

function encodeBareHeaderJson(value) {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
}

function sanitizeStatusText(text) {
  return String(text || '').replace(/[^\x20-\x7e]/g, '').slice(0, 100);
}

function canonicalHeaderName(name) {
  return name.replace(/(^|-)([a-z])/g, (match, dash, letter) => dash + letter.toUpperCase());
}

function parseResponseHeaders(block) {
  const lines = block.split('\r\n');
  const statusLine = /^HTTP\/[\d.]+\s+(\d{3})(?:\s+(.*))?$/.exec(lines[0] || '');
  if (!statusLine) return null;
  const status = Number(statusLine[1]);
  const statusText = statusLine[2] || '';
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!name) continue;
    if (name === 'set-cookie') {
      if (headers[name] === undefined) headers[name] = [value];
      else headers[name].push(value);
    } else if (headers[name] !== undefined) {
      headers[name] = Array.isArray(headers[name]) ? headers[name].concat(value) : [headers[name], value];
    } else {
      headers[name] = value;
    }
  }
  delete headers['content-encoding'];
  delete headers['content-length'];
  delete headers['transfer-encoding'];
  delete headers['connection'];
  return { status, statusText, headers };
}

function relayWithCurl(req, res, info) {
  const method = String(req.method || 'GET').toUpperCase();
  const args = ['--silent', '--show-error', '--no-buffer', '--compressed', '--connect-timeout', '15', '--max-time', CURL_TIMEOUT_SECONDS];
  if (method === 'HEAD') {
    args.push('--head');
  } else {
    args.push('--request', method, '--include');
  }
  const hasBody = method !== 'GET' && method !== 'HEAD';
  if (hasBody) args.push('--data-binary', '@-');

  let hasUserAgent = false;
  info.headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (lower === 'user-agent') hasUserAgent = true;
    if (FORBIDDEN_SEND.has(lower) || lower.startsWith('x-bare-')) return;
    args.push('--header', canonicalHeaderName(lower) + ': ' + value);
  });
  if (!hasUserAgent) args.push('--header', 'User-Agent: ' + DEFAULT_UA);
  args.push(info.remote.toString());

  let released = false;
  const releaseOnce = () => {
    if (released) return;
    released = true;
    releaseCurl();
  };

  let child;
  try {
    child = spawn(CURL_BIN, args, {
      stdio: [hasBody ? 'pipe' : 'ignore', 'pipe', 'pipe'],
      windowsHide: true
    });
  } catch (err) {
    releaseOnce();
    sendJson(res, 502, { code: 'BAD_GATEWAY', message: 'curl could not start' });
    return;
  }

  let stderr = '';
  let headerBuffer = Buffer.alloc(0);
  let headersDone = false;
  let finalStatus = 0;
  let responseEnded = false;

  child.stderr.on('data', (chunk) => {
    if (stderr.length < 600) stderr += chunk.toString('utf8');
  });

  if (hasBody) {
    child.stdin.on('error', () => {});
    req.on('aborted', () => {
      try { child.kill(); } catch (err) { /* ignore */ }
    });
    req.pipe(child.stdin);
  }

  res.on('drain', () => {
    try { child.stdout.resume(); } catch (err) { /* ignore */ }
  });
  res.on('close', () => {
    if (!res.writableEnded) {
      try { child.kill(); } catch (err) { /* ignore */ }
    }
  });

  const finish = () => {
    if (!responseEnded) {
      responseEnded = true;
      try { res.end(); } catch (err) { /* ignore */ }
    }
  };

  const writeBody = (chunk) => {
    if (!chunk || !chunk.length || responseEnded) return;
    if (req.method === 'HEAD' || NULL_BODY.has(finalStatus)) return;
    if (!res.write(chunk)) {
      try { child.stdout.pause(); } catch (err) { /* ignore */ }
    }
  };

  child.stdout.on('data', (chunk) => {
    if (headersDone) {
      writeBody(chunk);
      return;
    }
    headerBuffer = Buffer.concat([headerBuffer, chunk]);
    for (;;) {
      const boundary = headerBuffer.indexOf('\r\n\r\n');
      if (boundary < 0) return;
      const block = headerBuffer.slice(0, boundary).toString('utf8');
      const rest = headerBuffer.slice(boundary + 4);
      const parsedBlock = parseResponseHeaders(block);
      if (!parsedBlock) {
        headerBuffer = Buffer.alloc(0);
        return;
      }
      if (parsedBlock.status >= 100 && parsedBlock.status < 200 && parsedBlock.status !== 101) {
        headerBuffer = rest;
        continue;
      }
      finalStatus = parsedBlock.status;
      headersDone = true;
      headerBuffer = Buffer.alloc(0);
      const outHeaders = {
        'cache-control': 'no-store',
        'x-robots-tag': 'noindex, nofollow',
        'x-bare-status': String(finalStatus),
        'x-bare-status-text': sanitizeStatusText(parsedBlock.statusText)
      };
      setBareHeaders(outHeaders, encodeBareHeaderJson(parsedBlock.headers));
      res.writeHead(200, outHeaders);
      if (req.method === 'HEAD' || NULL_BODY.has(finalStatus)) {
        finish();
        return;
      }
      if (rest.length) writeBody(rest);
      return;
    }
  });

  child.stdout.on('end', () => {
    if (headersDone) finish();
  });

  child.on('error', (err) => {
    releaseOnce();
    if (!res.headersSent) {
      sendJson(res, 502, { code: 'BAD_GATEWAY', message: String((err && err.message) || 'curl failed') });
    } else if (!responseEnded) {
      try { res.destroy(); } catch (e) { /* ignore */ }
    }
  });

  child.on('close', (code) => {
    releaseOnce();
    if (!headersDone) {
      const message = stderr.trim().slice(0, 300) || ('Upstream request failed (' + code + ')');
      if (!res.headersSent) sendJson(res, 502, { code: 'BAD_GATEWAY', message });
      return;
    }
    if (!responseEnded) {
      if (code === 0) finish();
      else if (!res.writableEnded) {
        try { res.destroy(); } catch (err) { /* ignore */ }
      }
    }
  });
}

async function handleBare(req, res, searchParams) {
  if (req.method === 'OPTIONS') {
    res.writeHead(200, { 'cache-control': 'no-store' });
    res.end();
    return;
  }

  let info;
  try {
    info = readBare(req, searchParams);
    await validateRemoteHost(info.remote.hostname);
  } catch (err) {
    sendJson(res, 400, { code: 'BAD_REQUEST', message: String(err.message || 'Bad bare request') });
    return;
  }

  await acquireCurl();
  if (res.destroyed) {
    releaseCurl();
    return;
  }
  relayWithCurl(req, res, info);
}

function serveStatic(req, res, pathname) {
  if (pathname === '/health') {
    sendJson(res, 200, { ok: true, service: 'thesis-proxy-local', time: new Date().toISOString() });
    return;
  }

  if (pathname === '/bare' || pathname === '/bare/') {
    sendJson(res, 200, { versions: ['v3'], language: 'Node-curl', project: { name: 'thesis-proxy-local', version: '1.0.0' } });
    return;
  }

  let relative = pathname;
  if (relative === '/') relative = '/index.html';
  if (/^\/~\/sj\/[^/]+\/[^/]+\/scramjet\.wasm\.js$/.test(relative)) relative = '/scramjet/scramjet.wasm.js';

  let decoded;
  try {
    decoded = decodeURIComponent(relative);
  } catch (err) {
    res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Bad path');
    return;
  }

  const file = path.normalize(path.join(PUBLIC_DIR, decoded));
  if (file !== PUBLIC_DIR && !file.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  fs.stat(file, (err, stat) => {
    if (err || !stat.isFile()) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(file).toLowerCase();
    const type = MIME[ext] || 'application/octet-stream';
    const noCache = ext === '.html' || ext === '.js' || ext === '.css' || ext === '.json';
    res.writeHead(200, {
      'content-type': type,
      'content-length': stat.size,
      'cache-control': noCache ? 'no-cache' : 'public, max-age=3600',
      'x-content-type-options': 'nosniff'
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(file).on('error', () => res.destroy()).pipe(res);
  });
}

function handleRequest(req, res) {
  if (!applyCors(req, res)) {
    res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end('Forbidden');
    return;
  }
  let parsedUrl;
  try {
    parsedUrl = new URL(req.url, 'http://' + HOST + ':' + PORT);
  } catch (err) {
    res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Bad request');
    return;
  }
  const pathname = parsedUrl.pathname;
  if (pathname === '/bare/v3' || pathname === '/bare/v3/') {
    handleBare(req, res, parsedUrl.searchParams).catch((err) => {
      console.error('Bare relay error:', err && err.stack ? err.stack : err);
      if (!res.headersSent) sendJson(res, 500, { code: 'UNKNOWN', message: String((err && err.message) || 'Proxy error') });
      else res.destroy(err);
    });
    return;
  }
  serveStatic(req, res, pathname);
}

let readyCount = 0;
for (let i = 0; i < RELAY_PORTS; i++) {
  const relayServer = http.createServer(handleRequest);
  relayServer.on('upgrade', (req, socket) => {
    socket.destroy();
  });
  relayServer.on('error', (err) => {
    console.error('Local proxy failed on port ' + (PORT + i) + ':', err && err.message ? err.message : err);
    process.exit(1);
  });
  relayServer.listen(PORT + i, HOST, () => {
    readyCount += 1;
    if (readyCount === RELAY_PORTS) {
      console.log('Thesis Proxy local relay is ready at http://' + HOST + ':' + PORT + ' (relay ports ' + PORT + '-' + (PORT + RELAY_PORTS - 1) + ')');
    }
  });
}
