// Closepoint — Cloudflare Pages advanced-mode worker.
// Needs a D1 database bound as DB (see schema.sql). Serves /api/* and falls
// through to the static app for everything else.
//
// Security model
// - Every customer is a workspace. Every query is filtered by the signed-in
//   user's workspace_id, so one customer can never read another's data.
// - Roles: admin (everything), manager (their region, or all if National),
//   rep (read their region, edit accounts, prospects and to-dos there).
// - Passwords are PBKDF2-SHA256 hashed. Optional two-step login (TOTP).
// - Every change is written to the audit log.

const SESSION_DAYS = 30;
const SETTINGS_KINDS = ['rule', 'region', 'template', 'setting', 'course'];
const REP_WRITE_KINDS = ['account', 'deal', 'todo'];
const ALL_KINDS = [...SETTINGS_KINDS, 'account', 'deal', 'todo', 'staff', 'incentive', 'campaign'];
const MAX_DATA = 64 * 1024;

const enc = new TextEncoder();
const now = () => new Date().toISOString();
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }
});
const err = (status, message) => json({ error: message }, status);
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const randomId = (n = 16) => b64(crypto.getRandomValues(new Uint8Array(n))).replace(/[+/=]/g, c => ({ '+': '-', '/': '_', '=': '' })[c]);
const clip = (v, n = 200) => String(v == null ? '' : v).trim().slice(0, n);
const validEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

// ---------- passwords ----------
async function hashPassword(password, saltB64) {
  const salt = saltB64 ? Uint8Array.from(atob(saltB64), c => c.charCodeAt(0)) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return { hash: b64(bits), salt: b64(salt) };
}
const safeEq = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };

// ---------- two-step login (TOTP, RFC 6238) ----------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32encode(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) { value = (value << 8) | b; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function b32decode(s) {
  let bits = 0, value = 0; const out = [];
  for (const ch of s.replace(/=+$/, '').toUpperCase()) { const i = B32.indexOf(ch); if (i < 0) continue; value = (value << 5) | i; bits += 5; if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
async function totpAt(secret, counter) {
  const key = await crypto.subtle.importKey('raw', b32decode(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new ArrayBuffer(8); const view = new DataView(msg);
  view.setUint32(0, Math.floor(counter / 2 ** 32)); view.setUint32(4, counter >>> 0);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const o = h[h.length - 1] & 15;
  const code = ((h[o] & 127) << 24 | h[o + 1] << 16 | h[o + 2] << 8 | h[o + 3]) % 1e6;
  return String(code).padStart(6, '0');
}
async function totpOk(secret, code) {
  code = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(code)) return false;
  const t = Math.floor(Date.now() / 30000);
  for (const d of [-1, 0, 1]) if (safeEq(await totpAt(secret, t + d), code)) return true;
  return false;
}

// ---------- sessions ----------
async function createSession(env, userId) {
  const token = randomId(32);
  await env.DB.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)').bind(token, userId, Date.now() + SESSION_DAYS * 86400000).run();
  return token;
}
async function auth(request, env) {
  const h = request.headers.get('authorization') || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!token) return null;
  const row = await env.DB.prepare(`SELECT u.*, s.token, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?`).bind(token).first();
  if (!row || row.expires_at < Date.now()) return null;
  return row;
}
const publicUser = u => ({ id: u.id, email: u.email, name: u.name, role: u.role, region: u.region, mfa: !!u.totp_secret, createdAt: u.created_at, lastLogin: u.last_login });

async function audit(env, user, action, kind = null, recId = null) {
  await env.DB.prepare('INSERT INTO audit (workspace_id, user_email, action, kind, rec_id, at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(user.workspace_id, user.email, action, kind, recId, now()).run();
}

// ---------- permissions ----------
const isNational = u => u.role === 'admin' || u.region === 'National';
const canRead = (u, region) => isNational(u) || !region || region === u.region;
function canWrite(u, kind, region) {
  if (u.role === 'admin') return true;
  if (SETTINGS_KINDS.includes(kind)) return false;
  if (!canRead(u, region)) return false;
  if (u.role === 'rep') return REP_WRITE_KINDS.includes(kind);
  return true; // manager
}

// ---------- handlers ----------
async function signup(env, body) {
  if (env.SIGNUP_OPEN === 'false') return err(403, 'Sign-ups are closed. Please start your trial from the website.');
  const company = clip(body.company, 80), name = clip(body.name, 80), email = clip(body.email, 120).toLowerCase(), password = String(body.password || '');
  if (!company || !name || !validEmail(email)) return err(400, 'Please fill in your company, name and a valid email.');
  if (password.length < 10) return err(400, 'Use a password of at least 10 characters.');
  if (await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first()) return err(409, 'That email already has an account. Sign in instead.');
  const wsId = 'ws_' + randomId(9), userId = 'u_' + randomId(9), at = now();
  const trialEnds = new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10);
  const { hash, salt } = await hashPassword(password);
  await env.DB.batch([
    env.DB.prepare('INSERT INTO workspaces (id, name, trial_ends, created_at) VALUES (?, ?, ?, ?)').bind(wsId, company, trialEnds, at),
    env.DB.prepare('INSERT INTO users (id, workspace_id, email, name, role, region, pw_hash, pw_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').bind(userId, wsId, email, name, 'admin', 'National', hash, salt, at),
  ]);
  const user = { id: userId, workspace_id: wsId, email };
  await audit(env, user, 'workspace_created');
  return json({ token: await createSession(env, userId) });
}

async function login(env, body) {
  const email = clip(body.email, 120).toLowerCase(), password = String(body.password || '');
  const since = new Date(Date.now() - 15 * 60000).toISOString();
  const fails = await env.DB.prepare(`SELECT COUNT(*) AS n FROM audit WHERE user_email = ? AND action = 'login_failed' AND at > ?`).bind(email, since).first();
  if (fails && fails.n >= 8) return err(429, 'Too many tries. Wait 15 minutes, then try again.');
  const u = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  const ok = u && safeEq((await hashPassword(password, u.pw_salt)).hash, u.pw_hash);
  if (!ok) {
    if (u) await audit(env, u, 'login_failed');
    else await env.DB.prepare('INSERT INTO audit (workspace_id, user_email, action, at) VALUES (?, ?, ?, ?)').bind('-', email, 'login_failed', now()).run();
    return err(401, 'That email and password don’t match.');
  }
  if (u.totp_secret) {
    if (!body.code) return json({ needCode: true });
    if (!(await totpOk(u.totp_secret, body.code))) { await audit(env, u, 'login_failed'); return err(401, 'That code didn’t work. Try the newest one.'); }
  }
  await env.DB.prepare('UPDATE users SET last_login = ? WHERE id = ?').bind(now(), u.id).run();
  await audit(env, u, 'login');
  return json({ token: await createSession(env, u.id) });
}

async function me(env, u) {
  const ws = await env.DB.prepare('SELECT id, name, plan, status, trial_ends FROM workspaces WHERE id = ?').bind(u.workspace_id).first();
  const team = await env.DB.prepare('SELECT * FROM users WHERE workspace_id = ? ORDER BY created_at').bind(u.workspace_id).all();
  return json({ user: publicUser(u), workspace: ws, team: team.results.map(x => ({ name: x.name, role: x.role, region: x.region, email: u.role === 'admin' ? x.email : undefined })) });
}

async function listRecords(env, u) {
  const rows = await env.DB.prepare('SELECT kind, id, region, owner, data, updated_at FROM records WHERE workspace_id = ?').bind(u.workspace_id).all();
  const out = [];
  for (const r of rows.results) {
    if (!SETTINGS_KINDS.includes(r.kind) && !canRead(u, r.region)) continue;
    out.push({ kind: r.kind, id: r.id, region: r.region, owner: r.owner, updatedAt: r.updated_at, data: JSON.parse(r.data) });
  }
  return json({ records: out });
}

function cleanRecord(u, kind, id, body) {
  if (!ALL_KINDS.includes(kind)) return { error: 'Unknown record type.' };
  if (!/^[\w.-]{1,64}$/.test(id)) return { error: 'Bad record id.' };
  const data = body.data;
  if (!data || typeof data !== 'object') return { error: 'Missing data.' };
  const text = JSON.stringify(data);
  if (text.length > MAX_DATA) return { error: 'Record is too large.' };
  let region = body.region == null ? null : clip(body.region, 40);
  if (!isNational(u) && !SETTINGS_KINDS.includes(kind)) region = u.region; // non-national users always save into their own region
  return { kind, id, region, owner: clip(body.owner || u.email, 120), text };
}

async function putRecord(env, u, kind, id, body) {
  const r = cleanRecord(u, kind, id, body);
  if (r.error) return err(400, r.error);
  const existing = await env.DB.prepare('SELECT region FROM records WHERE workspace_id = ? AND kind = ? AND id = ?').bind(u.workspace_id, kind, id).first();
  if (existing && !canWrite(u, kind, existing.region)) return err(403, 'You can’t change this record.');
  if (!canWrite(u, kind, r.region)) return err(403, 'You can’t save this here.');
  await env.DB.prepare(`INSERT INTO records (workspace_id, kind, id, region, owner, data, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (workspace_id, kind, id) DO UPDATE SET region = excluded.region, owner = excluded.owner, data = excluded.data, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
    .bind(u.workspace_id, kind, id, r.region, r.owner, r.text, now(), u.email).run();
  await audit(env, u, existing ? 'update' : 'create', kind, id);
  return json({ ok: true });
}

async function deleteRecord(env, u, kind, id) {
  if (u.role === 'rep') return err(403, 'Ask a manager to delete this.');
  const existing = await env.DB.prepare('SELECT region FROM records WHERE workspace_id = ? AND kind = ? AND id = ?').bind(u.workspace_id, kind, id).first();
  if (!existing) return json({ ok: true });
  if (!canWrite(u, kind, existing.region)) return err(403, 'You can’t delete this record.');
  await env.DB.prepare('DELETE FROM records WHERE workspace_id = ? AND kind = ? AND id = ?').bind(u.workspace_id, kind, id).run();
  await audit(env, u, 'delete', kind, id);
  return json({ ok: true });
}

async function bulk(env, u, body) {
  if (u.role !== 'admin') return err(403, 'Only an admin can import.');
  const list = Array.isArray(body.records) ? body.records.slice(0, 2000) : [];
  const stmts = [];
  for (const rec of list) {
    const r = cleanRecord(u, rec.kind, String(rec.id || ''), rec);
    if (r.error) return err(400, r.error + ' (' + rec.kind + ' ' + rec.id + ')');
    stmts.push(env.DB.prepare(`INSERT INTO records (workspace_id, kind, id, region, owner, data, updated_at, updated_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (workspace_id, kind, id) DO UPDATE SET region = excluded.region, owner = excluded.owner, data = excluded.data, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
      .bind(u.workspace_id, r.kind, r.id, r.region, r.owner, r.text, now(), u.email));
  }
  for (let i = 0; i < stmts.length; i += 100) await env.DB.batch(stmts.slice(i, i + 100));
  await audit(env, u, 'import:' + stmts.length);
  return json({ ok: true, count: stmts.length });
}

async function addUser(env, u, body) {
  if (u.role !== 'admin') return err(403, 'Only an admin can add people.');
  const name = clip(body.name, 80), email = clip(body.email, 120).toLowerCase(), role = body.role, region = clip(body.region || 'National', 40), password = String(body.password || '');
  if (!name || !validEmail(email) || !['admin', 'manager', 'rep'].includes(role)) return err(400, 'Please give a name, a valid email and a role.');
  if (password.length < 10) return err(400, 'Give them a temporary password of at least 10 characters.');
  if (await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first()) return err(409, 'That email already has an account.');
  const { hash, salt } = await hashPassword(password);
  await env.DB.prepare('INSERT INTO users (id, workspace_id, email, name, role, region, pw_hash, pw_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
    .bind('u_' + randomId(9), u.workspace_id, email, name, role, region, hash, salt, now()).run();
  await audit(env, u, 'user_added', 'user', email);
  return json({ ok: true });
}

async function removeUser(env, u, email) {
  if (u.role !== 'admin') return err(403, 'Only an admin can remove people.');
  email = decodeURIComponent(email).toLowerCase();
  if (email === u.email) return err(400, 'You can’t remove yourself.');
  const t = await env.DB.prepare('SELECT id FROM users WHERE email = ? AND workspace_id = ?').bind(email, u.workspace_id).first();
  if (!t) return err(404, 'Not found.');
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(t.id),
    env.DB.prepare('DELETE FROM users WHERE id = ?').bind(t.id),
  ]);
  await audit(env, u, 'user_removed', 'user', email);
  return json({ ok: true });
}

async function changePassword(env, u, body) {
  const cur = String(body.current || ''), next = String(body.password || '');
  if (!safeEq((await hashPassword(cur, u.pw_salt)).hash, u.pw_hash)) return err(401, 'Your current password is wrong.');
  if (next.length < 10) return err(400, 'Use at least 10 characters.');
  const { hash, salt } = await hashPassword(next);
  await env.DB.prepare('UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?').bind(hash, salt, u.id).run();
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?').bind(u.id, u.token).run();
  await audit(env, u, 'password_changed');
  return json({ ok: true });
}

async function mfaSetup(env, u) {
  const secret = b32encode(crypto.getRandomValues(new Uint8Array(20)));
  await env.DB.prepare('UPDATE users SET totp_pending = ? WHERE id = ?').bind(secret, u.id).run();
  const label = encodeURIComponent('Closepoint:' + u.email);
  return json({ secret, uri: `otpauth://totp/${label}?secret=${secret}&issuer=Closepoint&digits=6&period=30` });
}
async function mfaEnable(env, u, body) {
  if (!u.totp_pending) return err(400, 'Start two-step login setup first.');
  if (!(await totpOk(u.totp_pending, body.code))) return err(400, 'That code didn’t work. Check your phone’s clock and try the newest code.');
  await env.DB.prepare('UPDATE users SET totp_secret = totp_pending, totp_pending = NULL WHERE id = ?').bind(u.id).run();
  await audit(env, u, 'mfa_on');
  return json({ ok: true });
}
async function mfaDisable(env, u, body) {
  if (!u.totp_secret) return json({ ok: true });
  if (!(await totpOk(u.totp_secret, body.code))) return err(400, 'That code didn’t work.');
  await env.DB.prepare('UPDATE users SET totp_secret = NULL WHERE id = ?').bind(u.id).run();
  await audit(env, u, 'mfa_off');
  return json({ ok: true });
}

async function auditLog(env, u) {
  if (u.role !== 'admin') return err(403, 'Only an admin can see the audit log.');
  const rows = await env.DB.prepare('SELECT user_email, action, kind, rec_id, at FROM audit WHERE workspace_id = ? ORDER BY seq DESC LIMIT 200').bind(u.workspace_id).all();
  return json({ log: rows.results });
}

async function exportAll(env, u) {
  if (u.role !== 'admin') return err(403, 'Only an admin can export everything.');
  const rows = await env.DB.prepare('SELECT kind, id, region, owner, data, updated_at FROM records WHERE workspace_id = ?').bind(u.workspace_id).all();
  return json({ exportedAt: now(), records: rows.results.map(r => ({ ...r, data: JSON.parse(r.data) })) });
}

async function api(request, env, path) {
  const method = request.method;
  let body = {};
  if (method === 'POST' || method === 'PUT') {
    const len = Number(request.headers.get('content-length') || 0);
    if (len > 2 * 1024 * 1024) return err(413, 'Too much data in one go.');
    try { body = await request.json(); } catch { return err(400, 'Bad request.'); }
  }
  if (path === '/api/signup' && method === 'POST') return signup(env, body);
  if (path === '/api/login' && method === 'POST') return login(env, body);

  const u = await auth(request, env);
  if (!u) return err(401, 'Please sign in.');

  if (path === '/api/logout' && method === 'POST') { await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(u.token).run(); return json({ ok: true }); }
  if (path === '/api/me' && method === 'GET') return me(env, u);
  if (path === '/api/records' && method === 'GET') return listRecords(env, u);
  if (path === '/api/records/bulk' && method === 'POST') return bulk(env, u, body);
  let m = path.match(/^\/api\/records\/([a-z]+)\/([\w.-]+)$/);
  if (m && method === 'PUT') return putRecord(env, u, m[1], m[2], body);
  if (m && method === 'DELETE') return deleteRecord(env, u, m[1], m[2]);
  if (path === '/api/users' && method === 'POST') return addUser(env, u, body);
  m = path.match(/^\/api\/users\/(.+)$/);
  if (m && method === 'DELETE') return removeUser(env, u, m[1]);
  if (path === '/api/password' && method === 'POST') return changePassword(env, u, body);
  if (path === '/api/mfa/setup' && method === 'POST') return mfaSetup(env, u);
  if (path === '/api/mfa/enable' && method === 'POST') return mfaEnable(env, u, body);
  if (path === '/api/mfa/disable' && method === 'POST') return mfaDisable(env, u, body);
  if (path === '/api/audit' && method === 'GET') return auditLog(env, u);
  if (path === '/api/export' && method === 'GET') return exportAll(env, u);
  return err(404, 'Not found.');
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) {
      if (!env.DB) return err(500, 'The database is not connected. Bind a D1 database as DB.');
      try { return await api(request, env, url.pathname); }
      catch (e) { console.error(e); return err(500, 'Something went wrong. Please try again.'); }
    }
    return env.ASSETS.fetch(request);
  }
};
