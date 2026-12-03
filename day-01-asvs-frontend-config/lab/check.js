// Answer key — run AFTER filling checklist.md.
// Each requirement should FAIL on the VULN build and PASS on the SECURE build.
const { spawn } = require('child_process');
const path = require('path');

const login = (b, username, password) => fetch(b + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }) });
const cookie = async (b) => (await login(b, 'alice', 'alice123')).headers.get('set-cookie') || '';
const payload = (c) => Buffer.from(/=([^;]+)/.exec(c)[1].split('.')[1], 'base64url').toString();
const head = async (b, name) => (await fetch(b + '/')).headers.get(name);

// [asvs id, level, requirement, test returning true when VIOLATED]
const REQS = [
  ['3.3.1', 'L1', 'Cookie có thuộc tính Secure', async (b) => !/;\s*secure/i.test(await cookie(b))],
  ['3.4.2', 'L1', 'CORS chỉ cho origin trong allowlist', async (b) => (await fetch(b + '/api/me', { headers: { Origin: 'https://evil.example' } })).headers.get('access-control-allow-origin') === 'https://evil.example'],
  ['9.2.1', 'L1', 'Token có hạn và hạn được kiểm tra (exp)', async (b) => !/"exp"/.test(payload(await cookie(b)))],
  ['11.4.1', 'L1', 'Không dùng MD5 cho mật khẩu', async (b) => /"pwHash":"[a-f0-9]{32}"/.test(payload(await cookie(b)))],
  ['3.3.2', 'L2', 'Cookie có SameSite', async (b) => !/samesite/i.test(await cookie(b))],
  ['3.3.3', 'L2', 'Cookie dùng tiền tố __Host-', async (b) => !/^__Host-/.test(await cookie(b))],
  ['3.3.4', 'L2', 'Cookie phiên có HttpOnly', async (b) => !/httponly/i.test(await cookie(b))],
  ['3.4.3', 'L2', 'Có Content-Security-Policy (object-src, base-uri)', async (b) => !/object-src 'none'.*base-uri 'none'/.test((await head(b, 'content-security-policy')) || '')],
  ['3.4.4', 'L2', 'X-Content-Type-Options: nosniff', async (b) => (await head(b, 'x-content-type-options')) !== 'nosniff'],
  ['3.4.5', 'L2', 'Có Referrer-Policy', async (b) => !(await head(b, 'referrer-policy'))],
  ['3.4.6', 'L2', 'CSP có frame-ancestors', async (b) => !/frame-ancestors/.test((await head(b, 'content-security-policy')) || '')],
  ['13.4.2', 'L2', 'Tắt debug ở production', async (b) => (await fetch(b + '/api/internal/debug')).status === 200],
  ['16.5.1', 'L2', 'Lỗi trả thông báo chung, không lộ stack trace', async (b) => 'stack' in (await (await fetch(b + '/api/products?id=abc')).json())],
  ['13.4.6', 'L3', '(bonus) Không lộ version của backend', async (b) => !!((await head(b, 'server')) || (await head(b, 'x-powered-by')))],
  ['6.3.8', 'L3', '(bonus) Không đoán được username qua thông báo lỗi', async (b) => (await (await login(b, 'nobody', 'x')).json()).error !== (await (await login(b, 'alice', 'x')).json()).error],
  ['—', '—', '(bonus) Token không chứa dữ liệu nhạy cảm', async (b) => /apiKey|pwHash/.test(payload(await cookie(b)))],
  // Runs last: it locks the IP out of /api/login for a minute in SECURE mode.
  ['6.3.1', 'L1', 'Chống brute force khi đăng nhập', async (b) => { for (let i = 0; i < 6; i++) await login(b, 'admin', 'guess' + i); return (await login(b, 'admin', 'x')).status !== 429; }],
];

async function run(secure, port) {
  const p = spawn(process.execPath, [path.join(__dirname, 'server.js')], { env: { ...process.env, SECURE: secure ? '1' : '', PORT: port, EVIL_PORT: port + 1 } });
  await new Promise((r) => p.stdout.once('data', r));
  console.log(`\n=== ${secure ? 'SECURE' : 'VULN'} ===`);
  let ok = true;
  for (const [id, lvl, name, violated] of REQS) {
    const bad = await violated(`http://localhost:${port}`).catch(() => false);
    ok = ok && bad === !secure;
    console.log(`${bad === !secure ? 'OK  ' : 'FAIL'}  ${id.padEnd(6)} ${lvl}  ${bad ? '✗ vi phạm' : '✓ đạt   '}  ${name}`);
  }
  p.kill();
  return ok;
}
(async () => {
  const a = await run(false, 3100);
  const b = await run(true, 3200);
  process.exit(a && b ? 0 : 1);
})();
