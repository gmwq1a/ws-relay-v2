// relay.js v3 (hardened, pre-handshake rejects). Based on v2 of 2026-12-09.
// Same env as v2. Difference: key/cap/target checks happen at HTTP upgrade time and are
// refused with an HTTP error (no 101) instead of completing the WS handshake first.
// The private-IP check still needs DNS, so it runs before handleUpgrade too (no 101 for blocked hosts).
const http = require('http');
const net = require('net');
const dns = require('dns');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const SECRET = process.env.RELAY_SECRET;
if (!SECRET || SECRET.length < 24) { console.error('RELAY_SECRET missing or too short'); process.exit(1); }
const SECRET_BUF = Buffer.from(SECRET);
const PORT = process.env.PORT || 3000;
const GB = 1024 * 1024 * 1024;
const num = (v, d) => (Number.isFinite(parseFloat(v)) && parseFloat(v) >= 0 ? parseFloat(v) : d);
const DAILY_LIMIT_BYTES = num(process.env.DAILY_LIMIT_GB, 0.3) * GB;
const MAX_PER_IP = Math.floor(num(process.env.MAX_CONNS_PER_IP, 5));
const MAX_TOTAL = Math.floor(num(process.env.MAX_CONNS_TOTAL, 20));
const IDLE_MS = num(process.env.IDLE_SECONDS, 300) * 1000;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const BLOCKED_PORTS = new Set((process.env.BLOCKED_PORTS || '25,110,119,135,137,138,139,143,445,465,563,587,993,995,1433,3306,3389,5432,6379,11211,27017').split(',').map(Number));

const log = (...a) => console.log(new Date().toISOString(), ...a);

function srcOf(req) {
  if (TRUST_PROXY) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.length) { const p = xff.split(','); return p[p.length - 1].trim(); }
  }
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function isPrivate(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === '::' || l === '::1' || l.startsWith('fe8') || l.startsWith('fe9') || l.startsWith('fea') || l.startsWith('feb') || l.startsWith('fc') || l.startsWith('fd')) return true;
    const m = l.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (m) return isPrivate(m[1]);
    return false;
  }
  return true;
}

let day = new Date().toISOString().slice(0, 10);
let dayBytes = 0;
function rollDay() {
  const t = new Date().toISOString().slice(0, 10);
  if (t !== day) { day = t; dayBytes = 0; log(`DAY_ROLL ${day}`); }
}
const overDaily = () => DAILY_LIMIT_BYTES > 0 && dayBytes >= DAILY_LIMIT_BYTES;

const perIp = new Map();
let total = 0;
const badAttempts = new Map(); // ip -> {n, until}
function bump(ip) {
  const e = badAttempts.get(ip) || { n: 0, until: 0 };
  e.n++; if (e.n >= 10) { e.until = Date.now() + 10 * 60 * 1000; e.n = 0; }
  badAttempts.set(ip, e);
}
const banned = ip => { const e = badAttempts.get(ip); return e && e.until > Date.now(); };
setInterval(() => { const t = Date.now(); for (const [k, v] of badAttempts) if (v.until < t && v.n === 0) badAttempts.delete(k); }, 60000).unref();

function secretOk(s) {
  const b = Buffer.from(s || '');
  return b.length === SECRET_BUF.length && crypto.timingSafeEqual(b, SECRET_BUF);
}

const server = http.createServer((req, res) => { res.writeHead(404); res.end(); });
const wss = new WebSocketServer({ noServer: true, maxPayload: 4 * 1024 * 1024 });

function refuse(socket, code, msg) {
  try { socket.write(`HTTP/1.1 ${code} ${msg}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`); } catch (_) {}
  try { socket.destroy(); } catch (_) {}
}

server.on('upgrade', (req, socket) => {
  rollDay();
  const src = srcOf(req);
  if (banned(src)) { log(`REJECT src=${src} reason=banned`); return refuse(socket, 403, 'Forbidden'); }
  const parts = req.url.split('/').filter(Boolean);
  if (parts.length !== 2 || !secretOk(parts[0])) {
    bump(src); log(`REJECT src=${src} reason=bad_key_or_path`); return refuse(socket, 403, 'Forbidden');
  }
  if (overDaily()) { log(`REJECT src=${src} reason=daily_cap used=${dayBytes}`); return refuse(socket, 503, 'Service Unavailable'); }
  if (total >= MAX_TOTAL) { log(`REJECT src=${src} reason=total_conns max=${MAX_TOTAL}`); return refuse(socket, 429, 'Too Many Requests'); }
  if (MAX_PER_IP > 0 && (perIp.get(src) || 0) >= MAX_PER_IP) { log(`REJECT src=${src} reason=ip_conns max=${MAX_PER_IP}`); return refuse(socket, 429, 'Too Many Requests'); }
  let host, port;
  const idx = parts[1].lastIndexOf(':');
  host = decodeURIComponent(parts[1].slice(0, idx)); port = parts[1].slice(idx + 1);
  if (idx < 1 || !/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535 || host.length > 253) { log(`REJECT src=${src} reason=bad_target`); return refuse(socket, 403, 'Forbidden'); }
  port = Number(port);
  if (BLOCKED_PORTS.has(port)) { log(`REJECT src=${src} reason=blocked_port target=${host}:${port}`); return refuse(socket, 403, 'Forbidden'); }

  // count at upgrade time so simultaneous handshakes cannot race past the caps
  total++; perIp.set(src, (perIp.get(src) || 0) + 1);
  let released = false;
  const release = () => {
    if (released) return; released = true;
    total--; const n = (perIp.get(src) || 1) - 1; if (n <= 0) perIp.delete(src); else perIp.set(src, n);
  };

  const start = ip => {
    if (isPrivate(ip)) { log(`REJECT src=${src} reason=private_target target=${host}:${port} ip=${ip}`); release(); return refuse(socket, 403, 'Forbidden'); }
    wss.handleUpgrade(req, socket, Buffer.alloc(0), ws => {
      log(`CONNECT src=${src} target=${host}:${port} ip=${ip} conns=${perIp.get(src)} day_used=${dayBytes}`);
      tunnel(ws, src, host, port, ip, release);
    });
  };
  socket.on('error', () => release());
  if (net.isIP(host)) start(host);
  else dns.lookup(host, { all: false }, (err, addr) => { if (err) { log(`DNS_ERR src=${src} host=${host}`); release(); refuse(socket, 502, 'Bad Gateway'); } else start(addr); });
});

function tunnel(ws, src, host, port, ip, release) {
  let up = 0, down = 0, done = false, sock = null, idle;
  const finish = () => {
    if (done) return; done = true; clearTimeout(idle);
    release();
    log(`CLOSE src=${src} target=${host}:${port} up=${up} down=${down} day_used=${dayBytes}`);
    try { ws.terminate(); } catch (_) {} try { sock && sock.destroy(); } catch (_) {}
  };
  const touch = () => { clearTimeout(idle); idle = setTimeout(() => { log(`IDLE src=${src} target=${host}:${port}`); finish(); }, IDLE_MS); };
  touch();
  ws.on('close', finish); ws.on('error', finish);

  sock = net.connect({ host: ip, port });
  sock.setNoDelay(true);
  sock.on('data', d => {
    touch(); down += d.length; dayBytes += d.length;
    if (overDaily()) { log(`CUT src=${src} reason=daily_cap`); finish(); return; }
    if (ws.readyState !== 1) return;
    ws.send(d, { binary: true });
    if (ws.bufferedAmount > 1024 * 1024) { sock.pause(); const t = setInterval(() => { if (done) return clearInterval(t); if (ws.bufferedAmount < 256 * 1024) { clearInterval(t); sock.resume(); } }, 50); }
  });
  sock.on('error', e => { log(`TARGET_ERR src=${src} target=${host}:${port} ${e.code || ''}`); finish(); });
  sock.on('close', finish);
  sock.setTimeout(0);
  ws.on('message', d => {
    touch(); up += d.length; dayBytes += d.length;
    if (overDaily()) { log(`CUT src=${src} reason=daily_cap`); finish(); return; }
    if (!sock.write(d)) { ws.pause && ws.pause(); sock.once('drain', () => ws.resume && ws.resume()); }
  });
}

server.listen(PORT, () => log(`relay v3 listening :${PORT} daily_cap=${DAILY_LIMIT_BYTES}B per_ip=${MAX_PER_IP} total=${MAX_TOTAL} idle=${IDLE_MS}ms trust_proxy=${TRUST_PROXY}`));
