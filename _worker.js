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
const REP_WRITE_KINDS = ['account', 'deal', 'todo', 'progress'];
const ALL_KINDS = [...SETTINGS_KINDS, 'account', 'deal', 'todo', 'staff', 'incentive', 'campaign', 'progress', 'email'];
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

// Tables are created automatically on first use (same as schema.sql).
const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS workspaces ( id TEXT PRIMARY KEY, name TEXT NOT NULL, plan TEXT NOT NULL DEFAULT 'trial', status TEXT NOT NULL DEFAULT 'trialing', trial_ends TEXT, stripe_customer TEXT, stripe_sub TEXT, seats INTEGER, created_at TEXT NOT NULL )`,
  `CREATE INDEX IF NOT EXISTS ws_sub ON workspaces(stripe_sub)`,
  `CREATE TABLE IF NOT EXISTS pending_signups ( id TEXT PRIMARY KEY, company TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL, pw_hash TEXT NOT NULL, pw_salt TEXT NOT NULL, plan TEXT NOT NULL, seats INTEGER NOT NULL, session_id TEXT, workspace_id TEXT, token_issued INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL )`,
  `CREATE TABLE IF NOT EXISTS users ( id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL REFERENCES workspaces(id), email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin','manager','rep')), region TEXT NOT NULL DEFAULT 'National', pw_hash TEXT NOT NULL, pw_salt TEXT NOT NULL, totp_secret TEXT, totp_pending TEXT, created_at TEXT NOT NULL, last_login TEXT )`,
  `CREATE INDEX IF NOT EXISTS users_ws ON users(workspace_id)`,
  `CREATE TABLE IF NOT EXISTS sessions ( token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL )`,
  `CREATE TABLE IF NOT EXISTS records ( workspace_id TEXT NOT NULL REFERENCES workspaces(id), kind TEXT NOT NULL, id TEXT NOT NULL, region TEXT, owner TEXT, data TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT, PRIMARY KEY (workspace_id, kind, id) )`,
  `CREATE INDEX IF NOT EXISTS records_ws_kind ON records(workspace_id, kind)`,
  `CREATE TABLE IF NOT EXISTS audit ( seq INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, user_email TEXT NOT NULL, action TEXT NOT NULL, kind TEXT, rec_id TEXT, at TEXT NOT NULL )`,
  `CREATE INDEX IF NOT EXISTS audit_ws ON audit(workspace_id, seq)`,
  `CREATE TABLE IF NOT EXISTS setup_tokens ( token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL )`
];
let schemaReady = null;
const ensureSchema = env => schemaReady || (schemaReady = env.DB.batch(SCHEMA.map(q => env.DB.prepare(q))).catch(e => { schemaReady = null; throw e; }));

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


// ---------- billing (Stripe) ----------
// Env vars: STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET and one price id per plan and term:
// PRICE_STARTER_MONTHLY, PRICE_STARTER_ANNUAL, PRICE_TEAM_MONTHLY, PRICE_TEAM_ANNUAL,
// PRICE_NATIONAL_MONTHLY, PRICE_NATIONAL_ANNUAL. Optional: STRIPE_AUTOMATIC_TAX=true.
const PLANS = {
  starter: { min: 1, max: 1, seats: () => 3 },
  team: { min: 5, max: 500, seats: q => q },
  national: { min: 15, max: 2000, seats: q => q },
};
const ENDED = ['canceled', 'unpaid', 'incomplete_expired'];
const stripeOn = env => !!env.STRIPE_SECRET_KEY;

function form(obj, prefix = '', out = new URLSearchParams()) {
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === null) continue;
    const key = prefix ? `${prefix}[${k}]` : k;
    if (typeof v === 'object') form(v, key, out); else out.append(key, String(v));
  }
  return out;
}
async function stripe(env, method, path, params) {
  const base = env.STRIPE_API || 'https://api.stripe.com';
  const r = await fetch(base + '/v1/' + path, {
    method,
    headers: { authorization: 'Bearer ' + env.STRIPE_SECRET_KEY, 'content-type': 'application/x-www-form-urlencoded', 'stripe-version': '2024-06-20' },
    body: params ? form(params).toString() : undefined,
  });
  const j = await r.json();
  if (!r.ok) { console.error('stripe', path, JSON.stringify(j)); throw new Error((j.error && j.error.message) || 'Payment provider error'); }
  return j;
}

async function startCheckout(request, env, body) {
  if (!stripeOn(env)) return err(503, 'Online sign-up isn’t switched on yet.');
  const company = clip(body.company, 80), name = clip(body.name, 80), email = clip(body.email, 120).toLowerCase(), password = String(body.password || '');
  const plan = PLANS[body.plan] ? body.plan : null, term = body.term === 'annual' ? 'ANNUAL' : 'MONTHLY';
  if (!company || !name || !validEmail(email)) return err(400, 'Please fill in your company, name and a valid email.');
  if (password.length < 10) return err(400, 'Use a password of at least 10 characters.');
  if (!plan) return err(400, 'Choose a plan.');
  const p = PLANS[plan];
  const qty = Math.min(p.max, Math.max(p.min, Math.floor(Number(body.users) || p.min)));
  const price = env[`PRICE_${plan.toUpperCase()}_${term}`];
  if (!price) return err(503, 'That plan isn’t set up yet. Please email contact@designspirestudio.com.au.');
  if (await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first()) return err(409, 'That email already has an account. Sign in instead.');
  const id = 'p_' + randomId(24);
  const { hash, salt } = await hashPassword(password);
  const origin = new URL(request.url).origin;
  const session = await stripe(env, 'POST', 'checkout/sessions', {
    mode: 'subscription',
    customer_email: email,
    client_reference_id: id,
    line_items: { 0: { price, quantity: qty } },
    payment_method_collection: 'always',
    subscription_data: { trial_period_days: 14, trial_settings: { end_behavior: { missing_payment_method: 'cancel' } }, metadata: { company } },
    allow_promotion_codes: 'true',
    automatic_tax: env.STRIPE_AUTOMATIC_TAX === 'true' ? { enabled: 'true' } : undefined,
    tax_id_collection: env.STRIPE_AUTOMATIC_TAX === 'true' ? { enabled: 'true' } : undefined,
    success_url: `${origin}/signup?p=${id}&s={CHECKOUT_SESSION_ID}`,
    cancel_url: `${origin}/signup?cancelled=1`,
  });
  await env.DB.prepare('INSERT INTO pending_signups (id, company, name, email, pw_hash, pw_salt, plan, seats, session_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
    .bind(id, company, name, email, hash, salt, plan, p.seats(qty), session.id, now()).run();
  return json({ url: session.url });
}

// Creates the workspace once Stripe says checkout is complete. Safe to call twice.
async function provision(env, pendingId, session) {
  const p = await env.DB.prepare('SELECT * FROM pending_signups WHERE id = ?').bind(pendingId).first();
  if (!p || p.session_id !== session.id) return null;
  if (p.workspace_id) return p;
  if (await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(p.email).first()) return null;
  const wsId = 'ws_' + randomId(9), userId = 'u_' + randomId(9), at = now();
  const trialEnds = new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10);
  await env.DB.batch([
    env.DB.prepare('INSERT INTO workspaces (id, name, plan, status, trial_ends, stripe_customer, stripe_sub, seats, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .bind(wsId, p.company, p.plan, 'trialing', trialEnds, session.customer || null, session.subscription || null, p.seats, at),
    env.DB.prepare('INSERT INTO users (id, workspace_id, email, name, role, region, pw_hash, pw_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .bind(userId, wsId, p.email, p.name, 'admin', 'National', p.pw_hash, p.pw_salt, at),
    env.DB.prepare('UPDATE pending_signups SET workspace_id = ? WHERE id = ? AND workspace_id IS NULL').bind(wsId, pendingId),
  ]);
  await audit(env, { workspace_id: wsId, email: p.email }, 'workspace_created:' + p.plan);
  return { ...p, workspace_id: wsId };
}

// The sign-up page polls this after Stripe sends the person back.
async function checkoutStatus(env, url) {
  const id = url.searchParams.get('p') || '', sid = url.searchParams.get('s') || '';
  let p = await env.DB.prepare('SELECT * FROM pending_signups WHERE id = ?').bind(id).first();
  if (!p || p.session_id !== sid) return err(404, 'We couldn’t find that sign-up.');
  if (!p.workspace_id && stripeOn(env)) {
    const session = await stripe(env, 'GET', 'checkout/sessions/' + encodeURIComponent(sid));
    if (session.status === 'complete' && session.client_reference_id === id) p = await provision(env, id, session) || p;
  }
  if (!p.workspace_id) return json({ ready: false });
  if (p.token_issued) return json({ ready: true, signIn: true });
  const u = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(p.email).first();
  await env.DB.prepare('UPDATE pending_signups SET token_issued = 1 WHERE id = ?').bind(id).run();
  return json({ ready: true, token: await createSession(env, u.id) });
}

async function verifyStripe(env, raw, header) {
  if (!env.STRIPE_WEBHOOK_SECRET || !header) return false;
  const parts = Object.fromEntries(header.split(',').map(x => x.split('=')).filter(x => x[0] === 't').map(x => [x[0], x[1]]));
  const sigs = header.split(',').filter(x => x.startsWith('v1=')).map(x => x.slice(3));
  const t = Number(parts.t);
  if (!t || Math.abs(Date.now() / 1000 - t) > 300) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(env.STRIPE_WEBHOOK_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(`${t}.${raw}`)));
  const hex = [...mac].map(b => b.toString(16).padStart(2, '0')).join('');
  return sigs.some(s => safeEq(s, hex));
}

async function webhook(request, env) {
  const raw = await request.text();
  if (!(await verifyStripe(env, raw, request.headers.get('stripe-signature')))) return err(400, 'Bad signature');
  const ev = JSON.parse(raw), o = ev.data && ev.data.object;
  if (ev.type === 'checkout.session.completed' && o.client_reference_id) await provision(env, o.client_reference_id, o);
  if (ev.type && ev.type.startsWith('customer.subscription.')) {
    const status = ev.type === 'customer.subscription.deleted' ? 'canceled' : o.status;
    const trialEnds = o.trial_end ? new Date(o.trial_end * 1000).toISOString().slice(0, 10) : null;
    const item = o.items && o.items.data && o.items.data[0];
    const ws = await env.DB.prepare('SELECT id, plan FROM workspaces WHERE stripe_sub = ?').bind(o.id).first();
    if (ws) {
      const seats = item && PLANS[ws.plan] ? PLANS[ws.plan].seats(item.quantity || 1) : null;
      await env.DB.prepare('UPDATE workspaces SET status = ?, trial_ends = COALESCE(?, trial_ends), seats = COALESCE(?, seats) WHERE id = ?').bind(status, trialEnds, seats, ws.id).run();
    }
  }
  return json({ received: true });
}

async function billingPortal(request, env, u) {
  if (u.role !== 'admin') return err(403, 'Only an admin can manage billing.');
  const ws = await env.DB.prepare('SELECT stripe_customer FROM workspaces WHERE id = ?').bind(u.workspace_id).first();
  if (!stripeOn(env) || !ws || !ws.stripe_customer) return err(400, 'Billing isn’t set up for this workspace. Email contact@designspirestudio.com.au.');
  const s = await stripe(env, 'POST', 'billing_portal/sessions', { customer: ws.stripe_customer, return_url: new URL(request.url).origin + '/app/' });
  return json({ url: s.url });
}


// ---------- Go High Level ----------
// GHL takes the order and payment, then calls these from workflow webhook actions.
// Env: GHL_KEY (shared secret, sent as header x-closepoint-key), optional GHL_INBOUND_WEBHOOK
// (a GHL inbound-webhook URL that receives the set-password link).
const sha256 = async t => b64(await crypto.subtle.digest('SHA-256', enc.encode(t)));
const ghlOk = (request, env) => !!env.GHL_KEY && safeEq(request.headers.get('x-closepoint-key') || '', env.GHL_KEY);
const STATUS_MAP = { active: 'active', paid: 'active', trial: 'trialing', trialing: 'trialing', past_due: 'past_due', failed: 'past_due', overdue: 'past_due', cancelled: 'canceled', canceled: 'canceled', cancel: 'canceled', paused: 'unpaid', unpaid: 'unpaid' };

async function setupLink(request, env, userId, ttlMs = 7 * 86400000, reset = false) {
  const token = randomId(32);
  await env.DB.prepare('DELETE FROM setup_tokens WHERE user_id = ?').bind(userId).run();
  await env.DB.prepare('INSERT INTO setup_tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)').bind(await sha256(token), userId, Date.now() + ttlMs).run();
  return new URL(request.url).origin + '/welcome?' + (reset ? 'reset=1&' : '') + 't=' + token;
}
const toGhl = (env, payload) => env.GHL_INBOUND_WEBHOOK
  ? fetch(env.GHL_INBOUND_WEBHOOK, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) }).catch(e => console.error('ghl inbound', e))
  : Promise.resolve();

// Forgot password: always answers the same way, so it never reveals who has an account.
async function forgot(request, env, body) {
  const email = clip(body.email, 120).toLowerCase();
  const done = json({ ok: true, message: 'If that email has a Closepoint account, a reset link is on its way. It works for 2 hours.' });
  if (!validEmail(email)) return done;
  const since = new Date(Date.now() - 3600000).toISOString();
  const n = await env.DB.prepare(`SELECT COUNT(*) AS n FROM audit WHERE user_email = ? AND action = 'reset_requested' AND at > ?`).bind(email, since).first();
  if (n && n.n >= 3) return done;
  const u = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  if (!u) return done;
  await audit(env, u, 'reset_requested');
  const link = await setupLink(request, env, u.id, 2 * 3600000, true);
  await toGhl(env, { event: 'password_reset', email, name: u.name, closepoint_link: link });
  return done;
}
async function adminResetLink(request, env, u, body) {
  if (u.role !== 'admin') return err(403, 'Only an admin can reset passwords.');
  const email = clip(body.email, 120).toLowerCase();
  const t = await env.DB.prepare('SELECT id FROM users WHERE email = ? AND workspace_id = ?').bind(email, u.workspace_id).first();
  if (!t) return err(404, 'That person isn\u2019t in your workspace.');
  await audit(env, u, 'reset_link_made', 'user', email);
  return json({ link: await setupLink(request, env, t.id, 7 * 86400000, true) });
}

async function ghlProvision(request, env, body) {
  if (!ghlOk(request, env)) return err(401, 'Bad key');
  const email = clip(body.email, 120).toLowerCase(), name = clip(body.name || body.full_name || [body.first_name, body.last_name].filter(Boolean).join(' '), 80) || email;
  const company = clip(body.company || body.company_name, 80) || name;
  const plan = PLANS[String(body.plan || '').toLowerCase()] ? String(body.plan).toLowerCase() : 'team';
  if (!validEmail(email)) return err(400, 'A valid email is needed.');
  const p = PLANS[plan], qty = Math.min(p.max, Math.max(p.min, Math.floor(Number(body.users) || p.min)));
  let u = await env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
  if (u && u.pw_hash) {
    await env.DB.prepare(`UPDATE workspaces SET status = 'trialing' WHERE id = ? AND status IN ('canceled','unpaid')`).bind(u.workspace_id).run();
    return json({ ok: true, existing: true, link: new URL(request.url).origin + '/app/' });
  }
  if (!u) {
    const wsId = 'ws_' + randomId(9), userId = 'u_' + randomId(9), at = now();
    const trialEnds = new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10);
    await env.DB.batch([
      env.DB.prepare('INSERT INTO workspaces (id, name, plan, status, trial_ends, stripe_customer, seats, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .bind(wsId, company, plan, 'trialing', trialEnds, null, p.seats(qty), at),
      env.DB.prepare(`INSERT INTO users (id, workspace_id, email, name, role, region, pw_hash, pw_salt, created_at) VALUES (?, ?, ?, ?, 'admin', 'National', '', '', ?)`)
        .bind(userId, wsId, email, name, at),
    ]);
    await audit(env, { workspace_id: wsId, email }, 'workspace_created:ghl:' + plan);
    u = { id: userId };
  }
  const link = await setupLink(request, env, u.id);
  await toGhl(env, { event: 'welcome', email, contact_id: body.contact_id || null, closepoint_link: link, plan, users: qty });
  return json({ ok: true, link });
}

async function ghlStatus(request, env, body) {
  if (!ghlOk(request, env)) return err(401, 'Bad key');
  const email = clip(body.email, 120).toLowerCase(), status = STATUS_MAP[String(body.status || '').toLowerCase()];
  if (!status) return err(400, 'Status must be active, past_due, cancelled or paused.');
  const u = await env.DB.prepare('SELECT workspace_id FROM users WHERE email = ? AND role = \'admin\'').bind(email).first();
  if (!u) return err(404, 'No Closepoint admin with that email.');
  const seats = body.users && body.plan && PLANS[String(body.plan).toLowerCase()] ? PLANS[String(body.plan).toLowerCase()].seats(Number(body.users)) : null;
  await env.DB.prepare('UPDATE workspaces SET status = ?, seats = COALESCE(?, seats) WHERE id = ?').bind(status, seats, u.workspace_id).run();
  if (status === 'canceled') await env.DB.prepare('DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE workspace_id = ? AND role != \'admin\')').bind(u.workspace_id).run();
  await audit(env, { workspace_id: u.workspace_id, email: 'ghl' }, 'status:' + status);
  return json({ ok: true, status });
}

async function welcome(env, body) {
  const t = String(body.token || ''), password = String(body.password || '');
  if (password.length < 10) return err(400, 'Use a password of at least 10 characters.');
  const row = await env.DB.prepare('SELECT * FROM setup_tokens WHERE token_hash = ?').bind(await sha256(t)).first();
  if (!row || row.expires_at < Date.now()) return err(400, 'This link has expired. Ask us for a new one at contact@designspirestudio.com.au.');
  const { hash, salt } = await hashPassword(password);
  await env.DB.batch([
    env.DB.prepare('UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?').bind(hash, salt, row.user_id),
    env.DB.prepare('DELETE FROM setup_tokens WHERE user_id = ?').bind(row.user_id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(row.user_id),
  ]);
  const u = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(row.user_id).first();
  await audit(env, u, 'password_set');
  return json({ token: await createSession(env, u.id) });
}

// ---------- handlers ----------
async function signup(env, body) {
  if (env.SIGNUP_OPEN === 'false' || ((stripeOn(env) || env.GHL_KEY) && env.SIGNUP_OPEN !== 'true')) return err(403, 'Please start your trial from the sign-up page.');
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
  const ok = u && u.pw_hash && safeEq((await hashPassword(password, u.pw_salt)).hash, u.pw_hash);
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
  const ws = await env.DB.prepare('SELECT id, name, plan, status, trial_ends, seats, stripe_customer IS NOT NULL AS billing FROM workspaces WHERE id = ?').bind(u.workspace_id).first();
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
  if (text.length > (kind === 'course' ? 512 * 1024 : kind === 'email' ? 256 * 1024 : MAX_DATA)) return { error: 'Record is too large.' };
  let region = body.region == null ? null : clip(body.region, 40);
  if (!isNational(u) && !SETTINGS_KINDS.includes(kind)) region = u.region; // non-national users always save into their own region
  return { kind, id, region, owner: clip(body.owner || u.email, 120), text };
}

async function putRecord(env, u, kind, id, body) {
  const r = cleanRecord(u, kind, id, body);
  if (r.error) return err(400, r.error);
  // Training progress: people can only record their own.
  if (kind === 'progress' && u.role !== 'admin' && !id.startsWith('pr_' + u.id + '_')) return err(403, 'You can only save your own training progress.');
  if (kind === 'progress') r.owner = u.email;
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
  const ws = await env.DB.prepare('SELECT seats, (SELECT COUNT(*) FROM users WHERE workspace_id = ?) AS used FROM workspaces WHERE id = ?').bind(u.workspace_id, u.workspace_id).first();
  if (ws && ws.seats && ws.used >= ws.seats) return err(402, `Your plan includes ${ws.seats} users. Add more users in Billing first.`);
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
  if (path === '/api/stripe/webhook' && method === 'POST') return webhook(request, env);
  let body = {};
  if (method === 'POST' || method === 'PUT') {
    const len = Number(request.headers.get('content-length') || 0);
    if (len > 2 * 1024 * 1024) return err(413, 'Too much data in one go.');
    try { body = await request.json(); } catch { return err(400, 'Bad request.'); }
  }
  if (path === '/api/signup' && method === 'POST') return signup(env, body);
  if (path === '/api/login' && method === 'POST') return login(env, body);
  if (path === '/api/config' && method === 'GET') return json({ stripe: stripeOn(env), signupUrl: env.SIGNUP_URL || (stripeOn(env) ? '/signup' : null) });
  if (path === '/api/ghl/provision' && method === 'POST') return ghlProvision(request, env, body);
  if (path === '/api/ghl/status' && method === 'POST') return ghlStatus(request, env, body);
  if (path === '/api/welcome' && method === 'POST') return welcome(env, body);
  if (path === '/api/forgot' && method === 'POST') return forgot(request, env, body);
  if (path === '/api/checkout' && method === 'POST') return startCheckout(request, env, body);
  if (path === '/api/checkout/status' && method === 'GET') return checkoutStatus(env, new URL(request.url));

  const u = await auth(request, env);
  if (!u) return err(401, 'Please sign in.');

  if (method !== 'GET' && !['/api/logout', '/api/billing/portal', '/api/password'].includes(path)) {
    const ws = await env.DB.prepare('SELECT status FROM workspaces WHERE id = ?').bind(u.workspace_id).first();
    if (ws && ENDED.includes(ws.status)) return err(402, 'Your subscription has ended, so the workspace is read-only. An admin can restart it from Billing.');
  }
  if (path === '/api/billing/portal' && method === 'POST') return billingPortal(request, env, u);
  if (path === '/api/logout' && method === 'POST') { await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(u.token).run(); return json({ ok: true }); }
  if (path === '/api/me' && method === 'GET') return me(env, u);
  if (path === '/api/records' && method === 'GET') return listRecords(env, u);
  if (path === '/api/records/bulk' && method === 'POST') return bulk(env, u, body);
  let m = path.match(/^\/api\/records\/([a-z]+)\/([\w.-]+)$/);
  if (m && method === 'PUT') return putRecord(env, u, m[1], m[2], body);
  if (m && method === 'DELETE') return deleteRecord(env, u, m[1], m[2]);
  if (path === '/api/users' && method === 'POST') return addUser(env, u, body);
  if (path === '/api/users/reset' && method === 'POST') return adminResetLink(request, env, u, body);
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
      try { await ensureSchema(env); return await api(request, env, url.pathname); }
      catch (e) { console.error(e); return err(500, 'Something went wrong. Please try again.'); }
    }
    return env.ASSETS.fetch(request);
  }
};
