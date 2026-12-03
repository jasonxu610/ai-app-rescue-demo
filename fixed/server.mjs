// Fixed version of ../vulnerable/server.mjs. Same routes and features.
// Each change is tagged with the finding it closes (see AUDIT.md).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const PORT = Number(process.env.PORT || 4102);
const DATA_DIR = process.env.DATA_DIR || path.resolve('data-fixed');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const PROD = process.env.NODE_ENV === 'production';
const TOKEN_TTL_SECONDS = 60 * 60;

// V3: the signing secret comes from the environment. Production refuses to start without one.
let SECRET = process.env.TOKEN_SECRET || '';
if (SECRET.length < 32) {
  if (PROD) {
    console.error('TOKEN_SECRET must be set to at least 32 characters in production.');
    process.exit(1);
  }
  SECRET = crypto.randomBytes(32).toString('hex'); // dev only: tokens reset on every restart
  console.warn('TOKEN_SECRET not set, using a random development secret.');
}

// V5: passwords are stored as salted scrypt hashes
const hashPassword = (pw) => {
  const salt = crypto.randomBytes(16).toString('hex');
  return 'scrypt$' + salt + '$' + crypto.scryptSync(pw, salt, 64).toString('hex');
};
const checkPassword = (pw, stored) => {
  const [, salt, hash] = String(stored || 'scrypt$00$00').split('$');
  const a = crypto.scryptSync(String(pw), salt, 64);
  const b = Buffer.from(hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

fs.mkdirSync(DATA_DIR, { recursive: true });
let db = fs.existsSync(DB_FILE) ? JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) : { users: [], invoices: [] };
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));

// V9: no default admin. An admin is created only from environment variables.
const { ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;
if (ADMIN_EMAIL && ADMIN_PASSWORD && ADMIN_PASSWORD.length >= 12 && !db.users.find((u) => u.email === ADMIN_EMAIL.toLowerCase())) {
  db.users.push({ id: crypto.randomUUID(), email: ADMIN_EMAIL.toLowerCase(), passwordHash: hashPassword(ADMIN_PASSWORD), name: 'Admin', role: 'admin' });
}
save();

class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }

function sign(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
  return body + '.' + sig;
}
function verify(token) {
  const [body, sig] = String(token || '').split('.');
  if (!body || !sig) return null;
  const expected = Buffer.from(crypto.createHmac('sha256', SECRET).update(body).digest('base64url'));
  const given = Buffer.from(sig);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(body, 'base64url').toString()); } catch { return null; }
  if (!payload.exp || payload.exp < Date.now() / 1000) return null;
  return payload;
}
// V4: the role is read from the database on every request, never from the token or the client.
const currentUser = (req) => {
  const t = verify((req.headers.authorization || '').replace(/^Bearer /, ''));
  return t ? db.users.find((u) => u.id === t.sub) || null : null;
};
const requireUser = (req) => {
  const u = currentUser(req);
  if (!u) throw new HttpError(401, 'unauthorized');
  return u;
};

const SECURITY_HEADERS = { 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store' };
const send = (res, code, obj, extra = {}) => { res.writeHead(code, { 'content-type': 'application/json', ...SECURITY_HEADERS, ...extra }); res.end(JSON.stringify(obj)); };
// V6: HTML output is escaped and the page has a strict Content Security Policy
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const html = (res, body) => {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'", ...SECURITY_HEADERS });
  res.end(body);
};
const readJson = (req) => new Promise((resolve, reject) => {
  let raw = '';
  req.on('data', (c) => { raw += c; if (raw.length > 100_000) { reject(new HttpError(413, 'body too large')); req.destroy(); } });
  req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new HttpError(400, 'invalid JSON')); } });
});

const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// V8: failed logins are limited per email and IP
const failures = new Map();
const WINDOW_MS = 15 * 60 * 1000;
const MAX_FAILURES = 5;
const failKey = (email, req) => email + '|' + req.socket.remoteAddress;
const isLocked = (key) => { const f = failures.get(key); if (!f) return false; if (Date.now() - f.first > WINDOW_MS) { failures.delete(key); return false; } return f.count >= MAX_FAILURES; };
const noteFailure = (key) => { const f = failures.get(key); if (!f || Date.now() - f.first > WINDOW_MS) failures.set(key, { count: 1, first: Date.now() }); else f.count += 1; };

const routes = [];
const route = (method, pattern, handler) => {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
  routes.push({ method, re, keys, handler });
};
// V1, V2: every invoice lookup is scoped to the current user. Other users' invoices look like 404.
const ownInvoice = (user, id) => db.invoices.find((i) => i.id === id && i.ownerId === user.id);

route('GET', '/healthz', ({ res }) => send(res, 200, { ok: true }));

route('POST', '/api/register', ({ res, body }) => {
  const email = str(body.email, 254).toLowerCase();
  const password = typeof body.password === 'string' ? body.password : '';
  if (!EMAIL_RE.test(email)) throw new HttpError(400, 'valid email required');
  if (password.length < 8 || password.length > 200) throw new HttpError(400, 'password must be 8-200 characters');
  if (db.users.find((u) => u.email === email)) throw new HttpError(409, 'email taken');
  const user = { id: crypto.randomUUID(), email, passwordHash: hashPassword(password), name: str(body.name, 100), role: 'user' };
  db.users.push(user);
  save();
  send(res, 201, { id: user.id });
});

route('POST', '/api/login', ({ req, res, body }) => {
  const email = str(body.email, 254).toLowerCase();
  const key = failKey(email, req);
  if (isLocked(key)) return send(res, 429, { error: 'too many failed attempts, try again later' }, { 'retry-after': String(WINDOW_MS / 1000) });
  const user = db.users.find((u) => u.email === email);
  const ok = checkPassword(body.password, user ? user.passwordHash : DUMMY_HASH) && Boolean(user);
  if (!ok) { noteFailure(key); return send(res, 401, { error: 'invalid credentials' }); }
  failures.delete(key);
  send(res, 200, { token: sign({ sub: user.id }) });
});

route('GET', '/api/me', ({ req, res }) => {
  const u = requireUser(req);
  send(res, 200, { id: u.id, email: u.email, name: u.name, role: u.role });
});

route('PATCH', '/api/me', ({ req, res, body }) => {
  const u = requireUser(req);
  if (body.name !== undefined) u.name = str(body.name, 100); // V4: only allow-listed fields
  save();
  send(res, 200, { id: u.id, name: u.name, role: u.role });
});

route('GET', '/api/invoices', ({ req, res }) => {
  const u = requireUser(req);
  send(res, 200, db.invoices.filter((i) => i.ownerId === u.id));
});

route('POST', '/api/invoices', ({ req, res, body }) => {
  const u = requireUser(req);
  const client = str(body.client, 200);
  const amount = Number(body.amount);
  if (!client) throw new HttpError(400, 'client required');
  if (!Number.isFinite(amount) || amount < 0 || amount > 10_000_000) throw new HttpError(400, 'amount must be a number between 0 and 10,000,000');
  const inv = { id: crypto.randomUUID(), ownerId: u.id, client, amount, note: str(body.note, 2000) };
  db.invoices.push(inv);
  save();
  send(res, 201, inv);
});

route('GET', '/api/invoices/:id', ({ req, res, params }) => {
  const inv = ownInvoice(requireUser(req), params.id);
  if (!inv) throw new HttpError(404, 'not found');
  send(res, 200, inv);
});

route('DELETE', '/api/invoices/:id', ({ req, res, params }) => {
  const u = requireUser(req);
  const inv = ownInvoice(u, params.id);
  if (!inv) throw new HttpError(404, 'not found');
  db.invoices = db.invoices.filter((i) => i !== inv);
  save();
  send(res, 200, { deleted: true });
});

route('GET', '/invoices/:id/view', ({ req, res, params }) => {
  const inv = ownInvoice(requireUser(req), params.id);
  if (!inv) throw new HttpError(404, 'not found');
  html(res, `<!doctype html><html><body><h1>Invoice ${esc(inv.id)}</h1><p>Client: ${esc(inv.client)}</p><p>Amount: $${esc(inv.amount)}</p><div class="note">${esc(inv.note)}</div></body></html>`);
});

route('GET', '/api/admin/users', ({ req, res }) => {
  const u = requireUser(req);
  if (u.role !== 'admin') throw new HttpError(403, 'forbidden');
  send(res, 200, db.users.map(({ id, email, name, role }) => ({ id, email, name, role }))); // no password hashes
});

http.createServer(async (req, res) => {
  const requestId = crypto.randomUUID().slice(0, 8);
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
    // V7: clients get a short message and a request id. Details stay in the server log.
    if (err instanceof HttpError) return send(res, err.status, { error: err.message });
    console.error(`[${requestId}]`, err);
    send(res, 500, { error: 'internal error', requestId });
  }
}).listen(PORT, '127.0.0.1', () => console.log('fixed app on http://127.0.0.1:' + PORT));
