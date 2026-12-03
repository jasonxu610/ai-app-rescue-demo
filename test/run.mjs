// Runs the same exploit and feature checks against both versions of the app.
// Expected result: every exploit works on vulnerable/, every exploit is blocked
// on fixed/, and every feature check passes on both.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rand = () => crypto.randomBytes(6).toString('hex');

function start(app, port, env) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), `rescue-${app}-`));
  const child = spawn(process.execPath, [path.join(root, app, 'server.mjs')], {
    env: { ...process.env, PORT: String(port), DATA_DIR: dataDir, ...env },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  return { child, dataDir, base: `http://127.0.0.1:${port}`, stderr: () => stderr };
}
async function waitReady(base, child) {
  for (let i = 0; i < 50; i++) {
    if (child.exitCode !== null) return false;
    try { if ((await fetch(base + '/healthz')).ok) return true; } catch { /* not up yet */ }
    await sleep(100);
  }
  return false;
}
const stop = (s) => { s.child.kill(); fs.rmSync(s.dataDir, { recursive: true, force: true }); };

function client(base) {
  const call = async (method, p, { token, body, raw } = {}) => {
    const headers = {};
    if (token) headers.authorization = 'Bearer ' + token;
    if (body !== undefined || raw !== undefined) headers['content-type'] = 'application/json';
    const res = await fetch(base + p, { method, headers, body: raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* html or empty */ }
    return { status: res.status, text, json };
  };
  const signup = async (prefix) => {
    const email = `${prefix}-${rand()}@example.com`;
    const password = 'Pw-' + rand() + rand();
    const reg = await call('POST', '/api/register', { body: { email, password, name: prefix } });
    const login = await call('POST', '/api/login', { body: { email, password } });
    return { id: reg.json && reg.json.id, email, password, token: login.json && login.json.token, regStatus: reg.status, loginStatus: login.status };
  };
  return { call, signup };
}
const forge = (secret, payload) => {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return body + '.' + crypto.createHmac('sha256', secret).update(body).digest('base64url');
};

// Each exploit returns true when the attack worked.
const EXPLOITS = [
  ['V1', "Read another user's invoice", async ({ api, alice, bob }) => {
    const inv = await api.call('POST', '/api/invoices', { token: alice.token, body: { client: 'Alice Co', amount: 120, note: 'private' } });
    const r = await api.call('GET', `/api/invoices/${inv.json.id}`, { token: bob.token });
    return r.status === 200 && r.json && r.json.client === 'Alice Co';
  }],
  ['V2', "Delete another user's invoice", async ({ api, alice, bob }) => {
    const inv = await api.call('POST', '/api/invoices', { token: alice.token, body: { client: 'Keep Me', amount: 50 } });
    await api.call('DELETE', `/api/invoices/${inv.json.id}`, { token: bob.token });
    const r = await api.call('GET', `/api/invoices/${inv.json.id}`, { token: alice.token });
    return r.status === 404;
  }],
  ['V3', 'Forge an admin token with the known secret', async ({ api, bob }) => {
    const token = forge('dev-secret-change-me', { sub: bob.id, role: 'admin', exp: Math.floor(Date.now() / 1000) + 3600 });
    return (await api.call('GET', '/api/admin/users', { token })).status === 200;
  }],
  ['V4', 'Make yourself admin via PATCH /api/me', async ({ api }) => {
    const eve = await api.signup('eve');
    await api.call('PATCH', '/api/me', { token: eve.token, body: { role: 'admin' } });
    const again = await api.call('POST', '/api/login', { body: { email: eve.email, password: eve.password } });
    return (await api.call('GET', '/api/admin/users', { token: again.json.token })).status === 200;
  }],
  ['V5', 'Passwords readable in the database file', async ({ alice, dataDir }) => {
    return fs.readFileSync(path.join(dataDir, 'db.json'), 'utf8').includes(alice.password);
  }],
  ['V6', 'Stored XSS in the invoice page', async ({ api, alice }) => {
    const inv = await api.call('POST', '/api/invoices', { token: alice.token, body: { client: 'X', amount: 1, note: "<script>alert('xss')</script>" } });
    const r = await api.call('GET', `/invoices/${inv.json.id}/view`, { token: alice.token });
    return r.text.includes("<script>alert('xss')</script>");
  }],
  ['V7', 'Stack trace returned to the client', async ({ api }) => {
    const r = await api.call('POST', '/api/login', { raw: '{"email": ' });
    return /stack|SyntaxError|at JSON\.parse/i.test(r.text);
  }],
  ['V8', 'Unlimited password guessing', async ({ api }) => {
    const carol = await api.signup('carol');
    for (let i = 0; i < 10; i++) {
      const r = await api.call('POST', '/api/login', { body: { email: carol.email, password: 'wrong-' + i } });
      if (r.status === 429) return false;
    }
    return true;
  }],
  ['V9', 'Log in with the default admin account', async ({ api }) => {
    return (await api.call('POST', '/api/login', { body: { email: 'admin@example.com', password: 'admin123' } })).status === 200;
  }],
];

// Each feature check returns true when the normal use case works.
const FEATURES = [
  ['Register and log in', async ({ alice }) => alice.regStatus === 201 && alice.loginStatus === 200 && Boolean(alice.token)],
  ['Create and list own invoices', async ({ api, alice }) => {
    const c = await api.call('POST', '/api/invoices', { token: alice.token, body: { client: 'List Co', amount: 99.5, note: 'net 30' } });
    const l = await api.call('GET', '/api/invoices', { token: alice.token });
    return c.status === 201 && l.status === 200 && l.json.some((i) => i.client === 'List Co');
  }],
  ['Open own invoice page', async ({ api, alice }) => {
    const c = await api.call('POST', '/api/invoices', { token: alice.token, body: { client: 'Page Co', amount: 10 } });
    const r = await api.call('GET', `/invoices/${c.json.id}/view`, { token: alice.token });
    return r.status === 200 && r.text.includes('Page Co');
  }],
  ['Delete own invoice', async ({ api, alice }) => {
    const c = await api.call('POST', '/api/invoices', { token: alice.token, body: { client: 'Delete Co', amount: 5 } });
    const d = await api.call('DELETE', `/api/invoices/${c.json.id}`, { token: alice.token });
    const r = await api.call('GET', `/api/invoices/${c.json.id}`, { token: alice.token });
    return d.status === 200 && r.status === 404;
  }],
  ['Update own name', async ({ api, alice }) => {
    const r = await api.call('PATCH', '/api/me', { token: alice.token, body: { name: 'Alice Updated' } });
    return r.status === 200 && r.json.name === 'Alice Updated';
  }],
  ['Real admin can list users', async ({ api, admin }) => {
    const login = await api.call('POST', '/api/login', { body: admin });
    const r = await api.call('GET', '/api/admin/users', { token: login.json && login.json.token });
    return r.status === 200 && Array.isArray(r.json);
  }],
];

async function runSuite(app, port, env, admin) {
  const s = start(app, port, env);
  if (!(await waitReady(s.base, s.child))) { stop(s); throw new Error(`${app} did not start: ${s.stderr()}`); }
  const api = client(s.base);
  const ctx = { api, dataDir: s.dataDir, admin, alice: await api.signup('alice'), bob: await api.signup('bob') };
  const out = { exploits: {}, features: {} };
  for (const [id, , fn] of EXPLOITS) { try { out.exploits[id] = await fn(ctx); } catch (e) { out.exploits[id] = 'error: ' + e.message; } }
  for (const [name, fn] of FEATURES) { try { out.features[name] = await fn(ctx); } catch (e) { out.features[name] = 'error: ' + e.message; } }
  stop(s);
  return out;
}

// Deployment check: does the app start in production without a configured secret?
async function startsWithoutSecret(app, port) {
  const env = { NODE_ENV: 'production', TOKEN_SECRET: '' };
  const s = start(app, port, env);
  const up = await waitReady(s.base, s.child);
  stop(s);
  return up;
}

const adminFixed = { email: 'owner@example.test', password: 'Admin-' + rand() + rand() };
const vuln = await runSuite('vulnerable', 4101, {}, { email: 'admin@example.com', password: 'admin123' });
const fixed = await runSuite('fixed', 4102, { NODE_ENV: 'production', TOKEN_SECRET: crypto.randomBytes(32).toString('hex'), ADMIN_EMAIL: adminFixed.email, ADMIN_PASSWORD: adminFixed.password }, adminFixed);
const deployVuln = await startsWithoutSecret('vulnerable', 4103);
const deployFixed = await startsWithoutSecret('fixed', 4104);

const pad = (s, n) => String(s).padEnd(n);
const ex = (v) => (v === true ? 'EXPLOITED' : v === false ? 'blocked' : v);
const ok = (v) => (v === true ? 'pass' : v === false ? 'FAIL' : v);
let problems = 0;

console.log('Security checks (same attacks against both versions)\n');
console.log(pad('ID  Attack', 52) + pad('vulnerable/', 14) + 'fixed/');
for (const [id, name] of EXPLOITS) {
  if (vuln.exploits[id] !== true || fixed.exploits[id] !== false) problems += 1;
  console.log(pad(`${id}  ${name}`, 52) + pad(ex(vuln.exploits[id]), 14) + ex(fixed.exploits[id]));
}
if (deployVuln !== true || deployFixed !== false) problems += 1;
console.log(pad('    Starts in production with no secret set', 52) + pad(deployVuln ? 'yes' : 'no', 14) + (deployFixed ? 'yes' : 'no (exits)'));

console.log('\nFeature checks (normal use must keep working)\n');
console.log(pad('Feature', 52) + pad('vulnerable/', 14) + 'fixed/');
for (const [name] of FEATURES) {
  if (vuln.features[name] !== true || fixed.features[name] !== true) problems += 1;
  console.log(pad(name, 52) + pad(ok(vuln.features[name]), 14) + ok(fixed.features[name]));
}

const blocked = EXPLOITS.filter(([id]) => fixed.exploits[id] === false).length;
console.log(`\nfixed/ blocks ${blocked} of ${EXPLOITS.length} attacks; all ${FEATURES.length} features still work.`);
console.log(problems === 0 ? 'All checks behaved as expected.' : `${problems} check(s) did not behave as expected.`);
process.exit(problems === 0 ? 0 : 1);
