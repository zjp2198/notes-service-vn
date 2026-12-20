'use strict';
/* alexlin-app — personal Node.js app.
 * Zero dependencies, plain Node.js. Listens on $PORT / $SERVER_PORT, 0.0.0.0.
 * WebSocket path from WSPATH env. */
const http = require('http');
const net = require('net');
const dgram = require('dgram');
const crypto = require('crypto');

const UUID = process.env.UUID || crypto.randomUUID();
const WSPATH = process.env.WSPATH || '/app';
const UUID_BYTES = Buffer.from(UUID.replace(/-/g, ''), 'hex');
const PORT = parseInt(process.env.PORT || process.env.SERVER_PORT || '25858', 10);
const HOST = process.env.SERVER_IP || '0.0.0.0';
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_FRAME = 64 * 1024 * 1024;

function log(...a) { console.log(new Date().toISOString(), ...a); }

/* ---- WebSocket framing (server side) ---- */
function wsAccept(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}

// Build one unmasked server->client binary frame.
function wsFrame(payload) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.from([0x82, len]);
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x82; head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x82; head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([head, payload]);
}

// Incremental client->server frame parser. Calls onMessage(buf) per complete message.
function makeFrameParser(onMessage, onControl) {
  let buf = Buffer.alloc(0);
  let frag = null; // accumulated continuation payload
  return function feed(chunk) {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (buf.length < 2) return;
      const b0 = buf[0], b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const op = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2); off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        const big = buf.readBigUInt64BE(2);
        if (big > BigInt(MAX_FRAME)) { onControl('toobig'); return; }
        len = Number(big); off = 10;
      }
      if (len > MAX_FRAME) { onControl('toobig'); return; }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      let payload = buf.subarray(off + maskLen, off + maskLen + len);
      if (masked) {
        const key = buf.subarray(off, off + 4);
        const p = Buffer.alloc(len);
        for (let i = 0; i < len; i++) p[i] = payload[i] ^ key[i & 3];
        payload = p;
      }
      buf = buf.subarray(off + maskLen + len);
      if (op === 0x9) { onControl('ping', payload); continue; }      // ping
      if (op === 0x8) { onControl('close'); return; }                // close
      if (op === 0x1) { continue; }                                  // text: ignore
      if (op === 0x2 || op === 0x0) {
        if (op === 0x2) frag = payload;
        else if (frag) frag = Buffer.concat([frag, payload]);
        else frag = payload;
        if (fin) { const msg = frag; frag = null; if (msg.length) onMessage(msg); }
        continue;
      }
      // unknown opcode: ignore
    }
  };
}

/* ---- VLESS ---- */
function parseVlessHeader(buf) {
  // returns {headerLen, cmd, port, addr} or null if incomplete
  if (buf.length < 18) return null;
  if (buf[0] !== 0) return { error: 'bad version ' + buf[0] };
  if (!buf.subarray(1, 17).equals(UUID_BYTES)) return { error: 'bad uuid' };
  const addonLen = buf[17];
  let pos = 18 + addonLen;
  if (buf.length < pos + 4) return null;
  const cmd = buf[pos];
  const port = buf.readUInt16BE(pos + 1);
  const atyp = buf[pos + 3];
  pos += 4;
  let addr;
  if (atyp === 1) {
    if (buf.length < pos + 4) return null;
    addr = Array.from(buf.subarray(pos, pos + 4)).join('.');
    pos += 4;
  } else if (atyp === 2) {
    if (buf.length < pos + 1) return null;
    const n = buf[pos];
    if (buf.length < pos + 1 + n) return null;
    addr = buf.subarray(pos + 1, pos + 1 + n).toString('utf8');
    pos += 1 + n;
  } else if (atyp === 3) {
    if (buf.length < pos + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(pos + i).toString(16));
    addr = parts.join(':');
    pos += 16;
  } else {
    return { error: 'bad atyp ' + atyp };
  }
  return { headerLen: pos, cmd, port, addr };
}

function handleConn(sendRawFn, closeFn, peer) {
  let responded = false; // VLESS response header sent?
  let tcp = null;
  let udpSockets = new Map(); // "addr:port" -> dgram.Socket
  let closed = false;

  function sendRaw(data) {
    if (closed) return;
    try { sendRawFn(data); } catch (e) { /* ignore */ }
  }
  function sendVless(data) {
    if (!responded) { responded = true; sendRaw(Buffer.concat([Buffer.from([0x00, 0x00]), data])); }
    else sendRaw(data);
  }
  function cleanup() {
    if (closed) return;
    closed = true;
    try { closeFn(); } catch (e) {}
    if (tcp) { try { tcp.destroy(); } catch (e) {} tcp = null; }
    for (const s of udpSockets.values()) { try { s.close(); } catch (e) {} }
    udpSockets.clear();
  }
  function fail(msg) {
    log('close', peer, msg);
    cleanup();
  }

  let headerBuf = Buffer.alloc(0);
  let headerDone = false;

  function onVlessData(chunk) {
    if (!headerDone) {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const h = parseVlessHeader(headerBuf);
      if (h === null) return; // wait for more
      if (h.error) { fail(h.error); return; }
      headerDone = true;
      const rest = headerBuf.subarray(h.headerLen);
      headerBuf = null;
      log('connect', peer, 'cmd=' + h.cmd, h.addr + ':' + h.port);
      if (h.cmd === 1) {
        tcp = net.connect(h.port, h.addr);
        tcp.on('connect', () => {
          // send empty VLESS response header first so client knows relay is up
          if (!responded) { responded = true; sendRaw(Buffer.from([0x00, 0x00])); }
          if (rest.length) tcp.write(rest);
        });
        tcp.on('data', (d) => sendVless(d));
        tcp.on('error', (e) => fail('tcp error: ' + e.message));
        tcp.on('close', () => fail('tcp closed'));
      } else if (h.cmd === 2) {
        if (rest.length) handleUdpDatagrams(rest, h.addr, h.port);
      } else {
        fail('unsupported cmd ' + h.cmd);
      }
      return;
    }
    if (tcp) {
      tcp.write(chunk);
    } else {
      // UDP mode: chunk may contain several length-prefixed datagrams; target from header
      handleUdpDatagrams(chunk, null, null);
    }
  }

  // VLESS UDP: each datagram is 2-byte BE length + payload; target fixed from header.
  let udpTarget = null;
  function handleUdpDatagrams(chunk, addr, port) {
    if (addr) udpTarget = { addr, port };
    if (!udpTarget) return;
    let off = 0;
    while (off + 2 <= chunk.length) {
      const n = chunk.readUInt16BE(off);
      off += 2;
      if (off + n > chunk.length) break;
      const dg = chunk.subarray(off, off + n);
      off += n;
      const key = udpTarget.addr + ':' + udpTarget.port;
      let s = udpSockets.get(key);
      if (!s) {
        s = dgram.createSocket('udp4');
        s.on('message', (msg) => {
          const out = Buffer.alloc(2 + msg.length);
          out.writeUInt16BE(msg.length, 0);
          msg.copy(out, 2);
          sendVless(out);
        });
        s.on('error', () => {});
        udpSockets.set(key, s);
      }
      s.send(dg, udpTarget.port, udpTarget.addr, () => {});
    }
  }

  return { onVlessData, cleanup, fail };
}

const sessions = new Map();
function getSession(id) {
  let sess = sessions.get(id);
  if (sess) return sess;
  sess = { downRes: null, downBuf: [], nextSeq: 0, pending: new Map(), vless: null, timer: null };
  sess.vless = handleConn((d)=>{
    if (sess.downRes) { try{sess.downRes.write(d);}catch(e){} }
    else sess.downBuf.push(d);
  }, ()=>{
    if (sess.downRes) { try{sess.downRes.end();}catch(e){} }
    sessions.delete(id);
  }, 'xhttp:'+id.slice(0,8));
  sess.timer = setTimeout(()=>{ try{sess.vless.cleanup();}catch(e){} sessions.delete(id); }, 10*60*1000);
  sessions.set(id, sess);
  return sess;
}
const server = http.createServer((req, res) => {
  let pathname='';
  try { pathname=new URL(req.url,'http://x').pathname; } catch(e) {}
  const isApp = pathname === WSPATH || pathname.startsWith(WSPATH + '/');
  log('http', req.method, isApp ? 'app-path' : 'other');
  if (isApp && (req.method === 'POST' || req.method === 'GET')) {
    const rest = pathname.slice(WSPATH.length).replace(/^\//,'');
    const parts = rest.split('/').filter(Boolean);
    if (req.method === 'GET' && parts.length >= 1) {
      // packet-up downlink
      const sess = getSession(parts[0]);
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
      if (res.flushHeaders) res.flushHeaders();
      sess.downRes = res;
      for (const d of sess.downBuf) { try{res.write(d);}catch(e){} }
      sess.downBuf = [];
      res.on('close', ()=>{ if (sess.downRes===res) sess.downRes=null; });
      return;
    }
    if (req.method === 'POST' && parts.length >= 2) {
      // packet-up uplink: /path/session/seq
      const sess = getSession(parts[0]);
      const seq = parseInt(parts[1], 10);
      const chunks=[];
      req.on('data', c=>chunks.push(c));
      req.on('end', ()=>{
        const body = Buffer.concat(chunks);
        if (!Number.isNaN(seq)) {
          sess.pending.set(seq, body);
          while (sess.pending.has(sess.nextSeq)) {
            const b = sess.pending.get(sess.nextSeq);
            sess.pending.delete(sess.nextSeq);
            sess.nextSeq++;
            try{sess.vless.onVlessData(b);}catch(e){sess.vless.fail('xhttp '+e.message);}
          }
        } else {
          try{sess.vless.onVlessData(body);}catch(e){}
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ok');
      });
      req.on('error', ()=>{ try{res.end();}catch(e){} });
      return;
    }
    if (req.method === 'POST' && parts.length === 1) {
      // stream-up uplink
      const sess = getSession(parts[0]);
      req.on('data', (c)=>{ try{sess.vless.onVlessData(c);}catch(e){sess.vless.fail('xhttp '+e.message);} });
      req.on('end', ()=>{ res.writeHead(200,{'Content-Type':'text/plain'}); res.end('ok'); });
      req.on('error', ()=>{ try{res.end();}catch(e){} });
      return;
    }
    if (req.method === 'POST') {
      // stream-one fallback
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
      if (res.flushHeaders) res.flushHeaders();
      const sess = handleConn((d)=>{ try{res.write(d);}catch(e){} }, ()=>{ try{res.end();}catch(e){} }, req.socket.remoteAddress+':xhttp');
      req.on('data', (c)=>{ try{sess.onVlessData(c);}catch(e){sess.fail('xhttp '+e.message);} });
      req.on('end', ()=>sess.cleanup());
      req.on('error', ()=>sess.cleanup());
      res.on('close', ()=>sess.cleanup());
      return;
    }
  }
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('ok');
});

server.on('upgrade', (req, socket, head) => {
  try { const u=new URL(req.url,'http://x'); if (u.pathname !== WSPATH) { socket.destroy(); return; } } catch(e){ socket.destroy(); return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + wsAccept(key) + '\r\n\r\n'
  );
  if (head && head.length) socket.unshift(head);
  const sess = handleConn((d)=>socket.write(wsFrame(d)), ()=>socket.destroy(), socket.remoteAddress+':'+socket.remotePort);
  const feed = makeFrameParser(
    (msg) => { try { sess.onVlessData(msg); } catch (e) { sess.fail('vless: ' + e.message); } },
    (type, payload) => {
      if (type === 'ping') {
        const p = payload || Buffer.alloc(0);
        const len = p.length;
        let head2;
        if (len < 126) head2 = Buffer.from([0x8A, len]);
        else { head2 = Buffer.alloc(4); head2[0] = 0x8A; head2[1] = 126; head2.writeUInt16BE(len, 2); }
        try { socket.write(Buffer.concat([head2, p])); } catch (e) {}
      } else if (type === 'close' || type === 'toobig') {
        sess.fail('ws ' + type);
      }
    }
  );
  socket.on('data', (c) => { try { feed(c); } catch (e) { sess.fail('frame: ' + e.message); } });
  socket.on('error', () => sess.cleanup());
  socket.on('close', () => sess.cleanup());
});

server.listen(PORT, HOST, () => {
  log('alexlin-app listening on ' + HOST + ':' + PORT);
});
