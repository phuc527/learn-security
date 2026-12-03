// Day 1 lab: "ShopLite" — violates ASVS 5.0 L1/L2 requirements in V3, V6.3, V11.4, V13.4, V16.5.
// Intentionally vulnerable. Listens on 127.0.0.1 only.
// node server.js            → vulnerable app on :3000 + attacker site on :4000
// SECURE=1 node server.js   → fixed version; each fix is tagged with its ASVS id
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SECURE = process.env.SECURE === '1';
const PORT = Number(process.env.PORT || 3000);
const EVIL_PORT = Number(process.env.EVIL_PORT || 4000);
const APP_ORIGIN = `http://localhost:${PORT}`;
// Fake secrets — leaked by the debug endpoint in VULN mode.
const CONFIG = { JWT_SECRET: SECURE ? crypto.randomBytes(32).toString('hex') : 'shoplite-dev-secret', DB_PASSWORD: 'P@ssw0rd-prod-2026', STRIPE_KEY: 'sk_test_FAKE_51Hx9' };

// 11.4.1 (L1) no MD5 · 11.4.2 (L2) computationally intensive KDF → scrypt in SECURE mode
const hashPw = (pw, salt) => SECURE
  ? crypto.scryptSync(pw, salt, 32).toString('hex')
  : crypto.createHash('md5').update(pw).digest('hex');
const mkUser = (id, username, role, pw, apiKey) => {
  const salt = crypto.randomBytes(16).toString('hex');
  return { id, username, email: `${username}@shoplite.test`, role, salt, pwHash: hashPw(pw, salt), apiKey };
};
const USERS = [mkUser(1, 'alice', 'customer', 'alice123', 'ak_live_alice_7f3a'), mkUser(2, 'admin', 'admin', 'Adm1n!2026', 'ak_live_admin_91bc')];
const PRODUCTS = [{ id: 1, name: 'Keyboard', price: 49 }, { id: 2, name: 'Mouse', price: 19 }];

// 3.3.1 (L1) Secure attribute · 3.3.3 (L2) __Host- prefix. Chrome treats http://localhost as a secure context.
const COOKIE = SECURE ? '__Host-sid' : 'sid';

// --- minimal JWT (HS256) ---
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const sign = (data) => crypto.createHmac('sha256', CONFIG.JWT_SECRET).update(data).digest('base64url');
function issueToken(u) {
  const payload = SECURE
    ? { sub: u.id, role: u.role, exp: Math.floor(Date.now() / 1000) + 900 }
    : { sub: u.id, username: u.username, email: u.email, role: u.role, pwHash: u.pwHash, apiKey: u.apiKey }; // no exp, secrets inside
  const data = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payload)}`;
  return `${data}.${sign(data)}`;
}
function readToken(req) {
  const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([^;]+)`).exec(req.headers.cookie || '');
  if (!m) return null;
  const [h, p, s] = m[1].split('.');
  if (!s) return null;
  const expected = sign(`${h}.${p}`); // 9.1.1 (L1) verify signature before trusting content
  if (s.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(expected))) return null;
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
  if (payload.exp && payload.exp < Date.now() / 1000) return null; // 9.2.1 (L1) honour exp
  return payload;
}

function setHeaders(req, res) {
  const origin = req.headers.origin;
  if (SECURE) {
    // 3.4.3 (L2) CSP with object-src/base-uri 'none' · 3.4.6 (L2) frame-ancestors
    res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff'); // 3.4.4 (L2)
    res.setHeader('Referrer-Policy', 'no-referrer');     // 3.4.5 (L2)
    // 3.4.1 (L1) HSTS only applies over HTTPS. In production: Strict-Transport-Security: max-age=31536000; includeSubDomains
    if (origin === APP_ORIGIN) { res.setHeader('Access-Control-Allow-Origin', origin); res.setHeader('Vary', 'Origin'); } // 3.4.2 (L1) allowlist
  } else {
    res.setHeader('X-Powered-By', 'Express/4.16.0'); // 13.4.6 (L3) version disclosure
    res.setHeader('Server', 'ShopLite/0.9.2 (Ubuntu)');
    if (origin) { // 3.4.2 (L1) violated: reflects ANY origin with credentials
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
  }
}

const json = (res, code, body) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
const readBody = (req) => new Promise((ok) => { let b = ''; req.on('data', (c) => (b += c)); req.on('end', () => { try { ok(JSON.parse(b || '{}')); } catch { ok({}); } }); });
const serve = (res, file, type) => { res.writeHead(200, { 'Content-Type': type }); fs.createReadStream(path.join(__dirname, 'public', file)).pipe(res); };

const attempts = new Map(); // ponytail: in-memory per-IP counter, use Redis/WAF when running more than one instance

const app = http.createServer(async (req, res) => {
  setHeaders(req, res);
  const url = new URL(req.url, APP_ORIGIN);
  try {
    if (req.method === 'OPTIONS') { res.setHeader('Access-Control-Allow-Headers', 'Content-Type'); return res.writeHead(204).end(); }
    if (url.pathname === '/') return serve(res, 'index.html', 'text/html; charset=utf-8');
    if (url.pathname === '/app.js') return serve(res, 'app.js', 'text/javascript');

    if (url.pathname === '/api/login' && req.method === 'POST') {
      // 6.3.1 (L1) brute-force protection: max 5 failed logins / minute / IP
      const ip = req.socket.remoteAddress, now = Date.now();
      const recent = (attempts.get(ip) || []).filter((t) => now - t < 60000);
      if (SECURE && recent.length >= 5) return json(res, 429, { error: 'Too many failed attempts, try again in a minute' });
      const fail = (msg) => { attempts.set(ip, recent.concat(now)); return json(res, 401, { error: msg }); };
      const { username = '', password = '' } = await readBody(req);
      const u = USERS.find((x) => x.username === username);
      // 6.3.8 (L3) different messages reveal which usernames exist
      if (!u) return fail(SECURE ? 'Invalid username or password' : 'User does not exist');
      if (u.pwHash !== hashPw(password, u.salt)) return fail(SECURE ? 'Invalid username or password' : 'Wrong password');
      // 3.3.1 (L1) Secure · 3.3.2 (L2) SameSite · 3.3.3 (L2) __Host- · 3.3.4 (L2) HttpOnly
      const flags = SECURE ? '; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=900' : '; Path=/';
      res.setHeader('Set-Cookie', `${COOKIE}=${issueToken(u)}${flags}`);
      return json(res, 200, { ok: true, username: u.username });
    }

    if (url.pathname === '/api/me') {
      const t = readToken(req);
      if (!t) return json(res, 401, { error: 'Not logged in' });
      const u = USERS.find((x) => x.id === t.sub);
      return json(res, 200, { id: u.id, username: u.username, email: u.email, role: u.role, apiKey: u.apiKey });
    }

    if (url.pathname === '/api/logout') { res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; Max-Age=0${SECURE ? '; Secure' : ''}`); return json(res, 200, { ok: true }); }

    if (url.pathname === '/api/products') {
      const id = url.searchParams.get('id');
      if (!id) return json(res, 200, PRODUCTS);
      if (!/^\d+$/.test(id)) throw new TypeError(`Invalid product id "${id}" at ProductRepo.findById (/srv/shoplite/src/repo/product.js:42:11)`);
      const p = PRODUCTS.find((x) => x.id === Number(id));
      return p ? json(res, 200, p) : json(res, 404, { error: 'Not found' });
    }

    // 13.4.2 (L2) debug features enabled in production. Only referenced in app.js.
    if (url.pathname === '/api/internal/debug' && !SECURE) {
      return json(res, 200, { env: 'production', node: process.version, config: CONFIG, users: USERS.length });
    }

    json(res, 404, { error: 'Not found' });
  } catch (e) {
    // 16.5.1 (L2) generic message, no stack trace
    if (SECURE) json(res, 500, { error: 'Something went wrong', requestId: crypto.randomUUID() });
    else json(res, 500, { error: e.message, stack: e.stack });
  }
});

// Attacker site on another origin: tries to read the victim's profile with their cookie.
const evil = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(fs.readFileSync(path.join(__dirname, 'evil.html'), 'utf8').split('__APP__').join(APP_ORIGIN));
});

app.listen(PORT, '127.0.0.1', () => console.log(`[${SECURE ? 'SECURE' : 'VULN'}] ShopLite  → ${APP_ORIGIN}`));
evil.listen(EVIL_PORT, '127.0.0.1', () => console.log(`          Attacker → http://localhost:${EVIL_PORT}`));
