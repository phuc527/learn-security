// ShopLite frontend
// TODO(dev): remove before release — internal diagnostics at /api/internal/debug
const $ = (id) => document.getElementById(id);

async function loadMe() {
  const r = await fetch('/api/me');
  $('me').textContent = r.ok ? JSON.stringify(await r.json(), null, 2) : 'Chưa đăng nhập';
}

$('login').addEventListener('submit', async (e) => {
  e.preventDefault();
  const r = await fetch('/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: $('u').value, password: $('p').value }),
  });
  const body = await r.json();
  $('msg').textContent = r.ok ? 'Đăng nhập thành công' : body.error;
  loadMe();
});

fetch('/api/products').then((r) => r.json()).then((list) => {
  for (const p of list) {
    const li = document.createElement('li');
    li.textContent = `${p.name}: $${p.price}`;
    $('products').append(li);
  }
});
loadMe();
