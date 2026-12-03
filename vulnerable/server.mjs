// INTENTIONALLY VULNERABLE. Do not deploy.
// A small invoice app written the way AI coding tools often produce it on the
// first pass: it works in the happy path, and it has the security bugs listed in
// AUDIT.md. The fixed version is in ../fixed/server.mjs.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const PORT = Number(process.env.PORT || 4101);
const DATA_DIR = process.env.DATA_DIR || path.resolve('data-vulnerable');
const DB_FILE = path.join(DATA_DIR, 'db.json');

// V3: hard-coded signing secret (also used in production)
const SECRET = 'dev-secret-change-me';

fs.mkdirSync(DATA_DIR, { recursive: true });
let db = fs.existsSync(DB_FILE)
  ? JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))
  : {
      nextId: 2,
      // V9: default admin account shipped with the code
      users: [{ id: '1', email: 'admin@example.com', password: 'admin123', name: 'Admin', role: 'admin' }],
      invoices: [],
    };
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
save();

function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  return body + '.' + sig;
}
function verify(token) {
  const [body, sig] = String(token || '').split('.');
  if (!body || !sig) return null;
  const expected = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  if (sig !== expected) return null;
  return JSON.parse(Buffer.from(body, 'base64url').toString()); // role comes from the token
}
const auth = (req) => verify((req.headers.authorization || '').replace('Bearer ', ''));

const send = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
const html = (res, body) => { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(body); };
const readJson = (req) => new Promise((resolve, reject) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch (e) { reject(e); } });
});

const routes = [];
const route = (method, pattern, handler) => {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
  routes.push({ method, re, keys, handler });
};

route('GET', '/healthz', ({ res }) => send(res, 200, { ok: true }));

route('POST', '/api/register', ({ res, body }) => {
  if (!body.email || !body.password) return send(res, 400, { error: 'email and password required' });
  if (db.users.find((u) => u.email === body.email)) return send(res, 409, { error: 'email taken' });
  const user = { id: String(db.nextId++), email: body.email, password: body.password, name: body.name || '', role: 'user' }; // V5: plaintext password
  db.users.push(user);
  save();
  send(res, 201, { id: user.id });
});

route('POST', '/api/login', ({ res, body }) => {
  // V8: no limit on failed attempts
  const user = db.users.find((u) => u.email === body.email && u.password === body.password);
  if (!user) return send(res, 401, { error: 'invalid credentials' });
  send(res, 200, { token: sign({ sub: user.id, role: user.role }) }); // no expiry
});

route('GET', '/api/me', ({ req, res }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  const user = db.users.find((u) => u.id === t.sub);
  send(res, 200, { id: user.id, email: user.email, name: user.name, role: user.role });
});

route('PATCH', '/api/me', ({ req, res, body }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  const user = db.users.find((u) => u.id === t.sub);
  Object.assign(user, body); // V4: mass assignment, "role" can be set by the user
  save();
  send(res, 200, { id: user.id, name: user.name, role: user.role });
});

route('GET', '/api/invoices', ({ req, res }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  send(res, 200, db.invoices.filter((i) => i.ownerId === t.sub));
});

route('POST', '/api/invoices', ({ req, res, body }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  const inv = { id: String(db.nextId++), ownerId: t.sub, client: body.client, amount: body.amount, note: body.note || '' };
  db.invoices.push(inv);
  save();
  send(res, 201, inv);
});

route('GET', '/api/invoices/:id', ({ req, res, params }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  const inv = db.invoices.find((i) => i.id === params.id); // V1: no ownership check
  if (!inv) return send(res, 404, { error: 'not found' });
  send(res, 200, inv);
});

route('DELETE', '/api/invoices/:id', ({ req, res, params }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  const idx = db.invoices.findIndex((i) => i.id === params.id); // V2: no ownership check
  if (idx < 0) return send(res, 404, { error: 'not found' });
  db.invoices.splice(idx, 1);
  save();
  send(res, 200, { deleted: true });
});

route('GET', '/invoices/:id/view', ({ req, res, params }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  const inv = db.invoices.find((i) => i.id === params.id);
  if (!inv) return send(res, 404, { error: 'not found' });
  // V6: user input inserted into HTML without escaping
  html(res, `<!doctype html><html><body><h1>Invoice ${inv.id}</h1><p>Client: ${inv.client}</p><p>Amount: $${inv.amount}</p><div class="note">${inv.note}</div></body></html>`);
});

route('GET', '/api/admin/users', ({ req, res }) => {
  const t = auth(req);
  if (!t) return send(res, 401, { error: 'unauthorized' });
  if (t.role !== 'admin') return send(res, 403, { error: 'forbidden' });
  send(res, 200, db.users); // includes passwords
});

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = url.pathname.match(r.re);
      if (!m) continue;
      const params = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])]));
      const body = ['POST', 'PATCH', 'PUT'].includes(req.method) ? await readJson(req) : {};
      return await r.handler({ req, res, params, body, url });
    }
    send(res, 404, { error: 'not found' });
  } catch (err) {
    send(res, 500, { error: err.message, stack: err.stack }); // V7: internals leaked to the client
  }
}).listen(PORT, '127.0.0.1', () => console.log('vulnerable app on http://127.0.0.1:' + PORT));
