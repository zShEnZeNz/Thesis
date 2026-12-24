(function (global) {
  'use strict';

  var ENDPOINT = '/bare/v3/';
  var LOCAL_RELAY_PORTS = 8;
  var BARE_HEADER_LIMIT = 3000;
  var DROP_REQUEST = new Set([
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
  var DROP_RESPONSE = new Set([
    'content-encoding',
    'content-length',
    'connection',
    'keep-alive',
    'transfer-encoding',
    'upgrade',
    'trailer'
  ]);

  function splitBareHeader(headers, value) {
    if (value.length <= BARE_HEADER_LIMIT) {
      headers.set('x-bare-headers', value);
      return;
    }
    var index = 0;
    for (var i = 0; i < value.length; i += BARE_HEADER_LIMIT) {
      headers.set('x-bare-headers-' + index, ';' + value.slice(i, i + BARE_HEADER_LIMIT));
      index += 1;
    }
  }

  function headersToObject(rawHeaders) {
    var result = {};
    if (!rawHeaders) return result;
    for (var i = 0; i < rawHeaders.length; i++) {
      var entry = rawHeaders[i];
      if (!entry || typeof entry[0] !== 'string') continue;
      var name = entry[0];
      var lower = name.toLowerCase();
      if (DROP_REQUEST.has(lower) || lower.indexOf('x-bare-') === 0) continue;
      var value = entry[1];
      if (typeof value !== 'string') continue;
      if (result[name] === undefined) {
        result[name] = value;
      } else if (Array.isArray(result[name])) {
        result[name].push(value);
      } else {
        result[name] = [result[name], value];
      }
    }
    return result;
  }

  function readRelayHeaders(headers) {
    var raw = headers.get('x-bare-headers');
    if (raw === null) {
      var chunks = [];
      headers.forEach(function (value, name) {
        var lower = name.toLowerCase();
        if (lower.indexOf('x-bare-headers-') !== 0) return;
        var index = parseInt(lower.slice('x-bare-headers-'.length), 10);
        if (Number.isFinite(index)) chunks[index] = value.charAt(0) === ';' ? value.slice(1) : value;
      });
      raw = chunks.join('');
    }
    if (!raw) return {};
    try {
      var parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
      return parsed;
    } catch (err) {
      return {};
    }
  }

  function objectToRawHeaders(object) {
    var out = [];
    Object.keys(object || {}).forEach(function (name) {
      var lower = name.toLowerCase();
      if (DROP_RESPONSE.has(lower)) return;
      var value = object[name];
      if (Array.isArray(value)) {
        value.forEach(function (entry) {
          if (typeof entry === 'string') out.push([lower, entry]);
        });
      } else if (typeof value === 'string') {
        out.push([lower, value]);
      }
    });
    return out;
  }

  function buildEndpoints(endpointUrl) {
    var list = [endpointUrl.href];
    var localHost = endpointUrl.hostname === '127.0.0.1' || endpointUrl.hostname === 'localhost';
    if (localHost && endpointUrl.pathname.indexOf('/bare/v3') === 0) {
      var basePort = parseInt(endpointUrl.port || (endpointUrl.protocol === 'https:' ? '443' : '80'), 10);
      for (var i = 1; i < LOCAL_RELAY_PORTS; i++) {
        var extra = new URL(endpointUrl.href);
        extra.port = String(basePort + i);
        list.push(extra.href);
      }
    }
    return list;
  }

  function ThesisBareTransport(endpoint) {
    var resolved = new URL(endpoint || ENDPOINT, global.location.href);
    this.endpoint = resolved.href;
    this.endpoints = buildEndpoints(resolved);
    this.relayIndex = 0;
    this.ready = true;
  }

  ThesisBareTransport.prototype.init = function () {
    this.ready = true;
    return Promise.resolve();
  };

  ThesisBareTransport.prototype.request = async function (remote, method, body, headers, signal) {
    var upper = String(method || 'GET').toUpperCase();
    if (global.ThesisAds && global.ThesisAds.isBlockedHost(remote.hostname)) {
      return { body: null, headers: [], status: 204, statusText: 'No Content' };
    }
    var bareHeaderJson = JSON.stringify(headersToObject(headers));
    var hasBody = body !== null && body !== undefined && upper !== 'GET' && upper !== 'HEAD';
    var simpleMethod = (upper === 'GET' || upper === 'HEAD') && !hasBody;
    var relayUrl = this.endpoints[this.relayIndex % this.endpoints.length];
    this.relayIndex += 1;
    var useQueryMode = false;
    if (simpleMethod && relayUrl !== this.endpoint) {
      var query = '?u=' + encodeURIComponent(remote.href) + '&h=' + encodeURIComponent(bareHeaderJson);
      if (query.length <= 6000) {
        relayUrl += query;
        useQueryMode = true;
      }
    }

    var init = {
      method: upper,
      redirect: 'manual',
      credentials: 'omit'
    };
    if (useQueryMode) {
      init.mode = 'cors';
    } else {
      var outer = new Headers();
      outer.set('x-bare-url', remote.href);
      splitBareHeader(outer, bareHeaderJson);
      init.headers = outer;
    }
    if (signal) init.signal = signal;
    if (hasBody) {
      init.body = body;
      if (typeof body === 'object' && typeof body.getReader === 'function') init.duplex = 'half';
    }

    var response;
    try {
      response = await fetch(relayUrl, init);
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
      throw new Error('The proxy relay did not answer.');
    }
    if (!response.ok) {
      var message = 'Proxy request failed (' + response.status + ')';
      try {
        var info = await response.json();
        if (info && info.message) message = info.message;
      } catch (err) { /* ignore */ }
      throw new Error(message);
    }

    var status = parseInt(response.headers.get('x-bare-status') || String(response.status), 10);
    var statusText = response.headers.get('x-bare-status-text') || response.statusText || '';
    var rawHeaders = objectToRawHeaders(readRelayHeaders(response.headers));
    var nullBody = upper === 'HEAD' || status === 101 || status === 204 || status === 205 || status === 304;
    return {
      body: nullBody ? null : response.body,
      headers: rawHeaders,
      status: Number.isFinite(status) ? status : response.status,
      statusText: statusText
    };
  };

  ThesisBareTransport.prototype.connect = function (url, protocols, requestHeaders, onopen, onmessage, onclose, onerror) {
    var wsUrl = new URL(this.endpoint);
    wsUrl.protocol = wsUrl.protocol === 'https:' ? 'wss:' : 'ws:';
    var socket = new WebSocket(wsUrl.toString());
    socket.binaryType = 'arraybuffer';
    var opened = false;
    var closedByUser = false;
    var requested = Object.keys(headersToObject(requestHeaders)).length ? headersToObject(requestHeaders) : {};

    socket.addEventListener('open', function () {
      try {
        socket.send(JSON.stringify({
          type: 'connect',
          remote: url.href,
          protocols: Array.isArray(protocols) ? protocols : [],
          headers: requested,
          forwardHeaders: []
        }));
      } catch (err) {
        if (!closedByUser) onerror('Could not start the WebSocket.');
      }
    });

    socket.addEventListener('message', function (event) {
      if (!opened) {
        var meta = null;
        if (typeof event.data === 'string') {
          try { meta = JSON.parse(event.data); } catch (err) { meta = null; }
        }
        if (!meta || meta.type !== 'open') {
          if (!closedByUser) onerror('The WebSocket relay sent an invalid reply.');
          try { socket.close(1011, 'Bad relay handshake'); } catch (err) { /* ignore */ }
          return;
        }
        opened = true;
        onopen(meta.protocol || '', '');
        return;
      }
      onmessage(event.data);
    });

    socket.addEventListener('error', function () {
      if (!opened && !closedByUser) onerror('The WebSocket relay failed.');
    });

    socket.addEventListener('close', function (event) {
      if (opened) onclose(event.code, event.reason || '');
      else if (!closedByUser) onerror('The WebSocket closed before it opened.');
    });

    return [
      function (data) {
        if (socket.readyState === 1) socket.send(data);
      },
      function (code, reason) {
        closedByUser = true;
        try { socket.close(code || 1000, reason || ''); } catch (err) { /* ignore */ }
      }
    ];
  };

  global.ThesisBareTransport = ThesisBareTransport;
})(self);
