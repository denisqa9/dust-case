'use strict';
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const IS_PROD = !!process.env.RAILWAY_ENVIRONMENT || process.env.NODE_ENV === 'production';
const SECRET = process.env.SESSION_SECRET || (IS_PROD ? null : 'dev-only-secret');
const COOKIE = 'dc_session';
const SESSION_DAYS = 30;

if (!SECRET) { console.error('SESSION_SECRET is not set'); process.exit(1); }

const pool = process.env.DATABASE_URL ? new Pool({ connectionString: process.env.DATABASE_URL, max: 5 }) : null;

function readSeed() {
  try { return JSON.parse(require('fs').readFileSync(path.join(__dirname, 'seed-cases.json'), 'utf8')); } catch (e) { return { packs: [] }; }
}

async function initDb() {
  if (!pool) { console.warn('DATABASE_URL is not set: running without database'); return; }
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      steam_id      TEXT PRIMARY KEY,
      persona_name  TEXT NOT NULL DEFAULT '',
      avatar_url    TEXT NOT NULL DEFAULT '',
      balance_coins BIGINT NOT NULL DEFAULT 0,
      balance_keys  BIGINT NOT NULL DEFAULT 0,
      created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
      last_login_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS banned BOOLEAN NOT NULL DEFAULT false`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS ban_reason TEXT NOT NULL DEFAULT ''`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS user_notes (
      id         SERIAL PRIMARY KEY,
      steam_id   TEXT NOT NULL REFERENCES users(steam_id) ON DELETE CASCADE,
      author     TEXT NOT NULL,
      body       TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS balance_log (
      id            SERIAL PRIMARY KEY,
      steam_id      TEXT NOT NULL REFERENCES users(steam_id) ON DELETE CASCADE,
      field         TEXT NOT NULL,
      delta         BIGINT NOT NULL,
      balance_after BIGINT NOT NULL,
      reason        TEXT NOT NULL DEFAULT '',
      admin         TEXT NOT NULL,
      created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS case_packs (
      id         SERIAL PRIMARY KEY,
      name       TEXT NOT NULL,
      show_title BOOLEAN NOT NULL DEFAULT true,
      sort       INT NOT NULL DEFAULT 0
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cases (
      id         SERIAL PRIMARY KEY,
      pack_id    INT NOT NULL REFERENCES case_packs(id) ON DELETE CASCADE,
      name       TEXT NOT NULL,
      price      INT,
      color      TEXT NOT NULL DEFAULT '#9db4d2',
      image      TEXT NOT NULL DEFAULT '',
      image_data BYTEA,
      image_ver  BIGINT NOT NULL DEFAULT 0,
      active     BOOLEAN NOT NULL DEFAULT true,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )`);
  await pool.query(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  await pool.query(`INSERT INTO settings (key, value) VALUES ('rub_per_token', '1') ON CONFLICT DO NOTHING`);
  const have = (await pool.query('SELECT count(*)::int AS n FROM case_packs')).rows[0].n;
  if (!have) {
    const seed = readSeed();
    for (let i = 0; i < seed.packs.length; i++) {
      const p = seed.packs[i];
      const pid = (await pool.query('INSERT INTO case_packs (name, show_title, sort) VALUES ($1,$2,$3) RETURNING id', [p.name, p.showTitle, i])).rows[0].id;
      for (const c of p.cases) await pool.query('INSERT INTO cases (pack_id, name, price, color, image) VALUES ($1,$2,$3,$4,$5)', [pid, c.name, c.price, c.color, c.image]);
    }
    console.log('Cases seeded');
  }
  /* packs added to the seed after the database already existed: insert once, right after the preceding seed pack */
  const seedNow = readSeed();
  for (const name of ['Capsules', 'Anime']) {
    const si = seedNow.packs.findIndex((p) => p.name === name);
    if (si < 0 || (await pool.query('SELECT 1 FROM case_packs WHERE name=$1', [name])).rowCount) continue;
    const done = (await pool.query(`SELECT value FROM settings WHERE key='seed_migrated'`)).rows[0];
    const list = done ? JSON.parse(done.value) : [];
    if (list.includes(name)) continue;
    const prev = si > 0 ? (await pool.query('SELECT sort FROM case_packs WHERE name=$1', [seedNow.packs[si - 1].name])).rows[0] : null;
    const at = prev ? prev.sort + 1 : 0;
    await pool.query('UPDATE case_packs SET sort = sort + 1 WHERE sort >= $1', [at]);
    const sp = seedNow.packs[si];
    const pid = (await pool.query('INSERT INTO case_packs (name, show_title, sort) VALUES ($1,$2,$3) RETURNING id', [sp.name, sp.showTitle, at])).rows[0].id;
    for (const c of sp.cases) await pool.query('INSERT INTO cases (pack_id, name, price, color, image) VALUES ($1,$2,$3,$4,$5)', [pid, c.name, c.price, c.color, c.image]);
    list.push(name);
    await pool.query(`INSERT INTO settings (key, value) VALUES ('seed_migrated', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [JSON.stringify(list)]);
    console.log('Seed pack added:', name);
  }
  /* one-time: move the Anime pack right after Dark Fantasy */
  if (!(await pool.query(`SELECT 1 FROM settings WHERE key='anime_moved'`)).rowCount) {
    const rows = (await pool.query('SELECT id, name FROM case_packs ORDER BY sort, id')).rows;
    const an = rows.find((r) => r.name === 'Anime'), df = rows.find((r) => r.name === 'Dark Fantasy');
    if (an && df) {
      const ids = rows.filter((r) => r.id !== an.id).map((r) => r.id);
      ids.splice(ids.indexOf(df.id) + 1, 0, an.id);
      for (let i = 0; i < ids.length; i++) await pool.query('UPDATE case_packs SET sort=$1 WHERE id=$2', [i, ids[i]]);
    }
    await pool.query(`INSERT INTO settings (key, value) VALUES ('anime_moved', '1') ON CONFLICT DO NOTHING`);
  }
  console.log('Database ready');
}

/* ---------- signed session cookie ---------- */
const b64 = (b) => Buffer.from(b).toString('base64url');
function sign(data) { return crypto.createHmac('sha256', SECRET).update(data).digest('base64url'); }
function makeToken(steamId) {
  const payload = b64(JSON.stringify({ id: steamId, exp: Date.now() + SESSION_DAYS * 864e5 }));
  return payload + '.' + sign(payload);
}
function readToken(token) {
  if (!token || token.indexOf('.') < 0) return null;
  const [payload, sig] = token.split('.');
  const good = sign(payload);
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return data.exp > Date.now() && /^\d{17}$/.test(data.id) ? data.id : null;
  } catch (e) { return null; }
}
function getCookie(req, name) {
  const m = (req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(name + '='));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : null;
}
function setSession(req, res, steamId) {
  res.cookie(COOKIE, makeToken(steamId), { httpOnly: true, sameSite: 'lax', secure: req.secure, maxAge: SESSION_DAYS * 864e5, path: '/' });
}

/* ---------- steam helpers ---------- */
function origin(req) {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/$/, '');
  return req.protocol + '://' + req.get('host');
}

async function fetchProfile(steamId) {
  const out = { name: 'Player', avatar: '' };
  try {
    if (process.env.STEAM_API_KEY) {
      const r = await fetch('https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/?key=' + encodeURIComponent(process.env.STEAM_API_KEY) + '&steamids=' + steamId);
      const j = await r.json();
      const p = j.response && j.response.players && j.response.players[0];
      if (p) { out.name = p.personaname || out.name; out.avatar = p.avatarfull || p.avatar || ''; return out; }
    }
    const r = await fetch('https://steamcommunity.com/profiles/' + steamId + '?xml=1');
    const xml = await r.text();
    const pick = (tag) => { const m = xml.match(new RegExp('<' + tag + '><!\\[CDATA\\[([\\s\\S]*?)\\]\\]></' + tag + '>')); return m ? m[1] : ''; };
    out.name = pick('steamID') || out.name;
    out.avatar = pick('avatarFull') || pick('avatarMedium') || '';
  } catch (e) { console.warn('profile fetch failed:', e.message); }
  return out;
}

/* ---------- app ---------- */
const app = express();
app.set('trust proxy', true);
app.disable('x-powered-by');

app.get('/auth/steam', (req, res) => {
  const o = origin(req);
  const id = 'http://specs.openid.net/auth/2.0/identifier_select';
  const q = new URLSearchParams({
    'openid.ns': 'http://specs.openid.net/auth/2.0',
    'openid.mode': 'checkid_setup',
    'openid.return_to': o + '/auth/steam/return',
    'openid.realm': o,
    'openid.identity': id,
    'openid.claimed_id': id
  });
  res.redirect('https://steamcommunity.com/openid/login?' + q);
});

app.get('/auth/steam/return', async (req, res) => {
  try {
    if (!pool) return res.status(503).send('Database is not configured');
    const q = req.query;
    if (q['openid.mode'] !== 'id_res') return res.redirect('/');
    if (q['openid.return_to'] !== origin(req) + '/auth/steam/return') return res.status(400).send('Bad return_to');
    const m = String(q['openid.claimed_id'] || '').match(/^https:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/);
    if (!m) return res.status(400).send('Bad claimed_id');

    const body = new URLSearchParams();
    Object.keys(q).forEach((k) => { if (k.startsWith('openid.')) body.set(k, String(q[k])); });
    body.set('openid.mode', 'check_authentication');
    const v = await fetch('https://steamcommunity.com/openid/login', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body
    });
    const text = await v.text();
    if (!/is_valid\s*:\s*true/.test(text)) return res.status(401).send('Steam verification failed');

    const steamId = m[1];
    const ban = await pool.query('SELECT banned FROM users WHERE steam_id=$1', [steamId]);
    if (ban.rows.length && ban.rows[0].banned) return res.status(403).send('Аккаунт заблокирован');
    const p = await fetchProfile(steamId);
    await pool.query(
      `INSERT INTO users (steam_id, persona_name, avatar_url) VALUES ($1,$2,$3)
       ON CONFLICT (steam_id) DO UPDATE SET persona_name=EXCLUDED.persona_name, avatar_url=EXCLUDED.avatar_url, last_login_at=now()`,
      [steamId, p.name, p.avatar]
    );
    setSession(req, res, steamId);
    const target = JSON.stringify(origin(req));
    return res.type('html').send('<!DOCTYPE html><meta charset="utf-8"><title>DUST CASE</title>' +
      '<body style="background:#0d0d0f;color:#fff;font-family:Arial,sans-serif;display:grid;place-items:center;height:100vh;margin:0">' +
      '<p>Вход выполнен…</p>' +
      '<script>(function(){if(window.name!=="steamLogin"){location.replace("/");return}' +
      'try{window.opener&&window.opener.postMessage({type:"steam-login"},' + target + ')}catch(e){}' +
      'window.close();setTimeout(function(){location.replace("/")},1500)})()</script>');

  } catch (e) {
    console.error('steam return error:', e);
    res.status(500).send('Login error');
  }
});

/* test login (no Steam): active only while DEV_FAKE_LOGIN=1 is set; fake user is display-only, never stored */
const DEV_FAKE = process.env.DEV_FAKE_LOGIN === '1';
const DEV_ID = '76561190000000000';
const isLocalReq = (req) => ['localhost', '127.0.0.1', '::1'].includes(req.hostname);
const FAKE_USER = { steamId: DEV_ID, name: 'TestPlayer', avatar: '', coins: 0, keys: 25.77 };
app.get('/auth/dev', (req, res) => {
  if (!DEV_FAKE) return res.status(404).end();
  setSession(req, res, DEV_ID);
  res.redirect('/');
});

app.get('/api/me', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const id = readToken(getCookie(req, COOKIE));
  if (DEV_FAKE && id === DEV_ID) return res.json({ user: FAKE_USER, dev: true });
  if (!id || !pool) return res.json({ user: null, dev: DEV_FAKE });
  try {
    const r = await pool.query('SELECT steam_id, persona_name, avatar_url, balance_coins, balance_keys, banned FROM users WHERE steam_id=$1', [id]);
    if (!r.rows.length || r.rows[0].banned) return res.json({ user: null, dev: DEV_FAKE });
    const u = r.rows[0];
    res.json({ user: { steamId: u.steam_id, name: u.persona_name, avatar: u.avatar_url, coins: Number(u.balance_coins), keys: Number(u.balance_keys) } });
  } catch (e) { console.error(e); res.json({ user: null }); }
});

app.post('/auth/logout', (req, res) => {
  res.clearCookie(COOKIE, { path: '/' });
  res.json({ ok: true });
});


/* ---------- admin CRM ---------- */
const ADMIN_LOGIN = process.env.ADMIN_LOGIN || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const ADMIN_COOKIE = 'dc_admin';
const loginAttempts = new Map();
const sha = (v) => crypto.createHash('sha256').update(String(v)).digest();
const safeEq = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));

function isAdmin(req) {
  const t = getCookie(req, ADMIN_COOKIE);
  if (!t || t.indexOf('.') < 0) return false;
  const [payload, sig] = t.split('.');
  const good = sign(payload);
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return false;
  try { const d = JSON.parse(Buffer.from(payload, 'base64url').toString()); return d.adm === 1 && d.exp > Date.now(); } catch (e) { return false; }
}
function requireAdmin(req, res, next) {
  if (!ADMIN_LOGIN || !ADMIN_PASSWORD) return res.status(503).json({ error: 'admin_not_configured' });
  if (!isAdmin(req)) return res.status(401).json({ error: 'unauthorized' });
  if (!pool) return res.status(503).json({ error: 'no_database' });
  next();
}
function requireAdminOnly(req, res, next) {
  if (!ADMIN_LOGIN || !ADMIN_PASSWORD) return res.status(503).json({ error: 'admin_not_configured' });
  if (!isAdmin(req)) return res.status(401).json({ error: 'unauthorized' });
  next();
}
const adminJson = express.json({ limit: '10kb' });
const num = (v) => Number(v);

app.get('/admin/api/session', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ configured: !!(ADMIN_LOGIN && ADMIN_PASSWORD), authed: isAdmin(req), login: isAdmin(req) ? ADMIN_LOGIN : null });
});

app.post('/admin/api/login', adminJson, (req, res) => {
  if (!ADMIN_LOGIN || !ADMIN_PASSWORD) return res.status(503).json({ error: 'admin_not_configured' });
  const ip = req.ip, now = Date.now();
  const rec = (loginAttempts.get(ip) || []).filter((t) => now - t < 10 * 60 * 1000);
  if (rec.length >= 8) return res.status(429).json({ error: 'too_many_attempts' });
  const { login, password } = req.body || {};
  const ok = safeEq(login || '', ADMIN_LOGIN) & safeEq(password || '', ADMIN_PASSWORD);
  if (!ok) { rec.push(now); loginAttempts.set(ip, rec); return res.status(401).json({ error: 'bad_credentials' }); }
  loginAttempts.delete(ip);
  const payload = b64(JSON.stringify({ adm: 1, exp: now + 12 * 36e5 }));
  res.cookie(ADMIN_COOKIE, payload + '.' + sign(payload), { httpOnly: true, sameSite: 'strict', secure: req.secure, maxAge: 12 * 36e5, path: '/admin' });
  res.json({ ok: true });
});

app.post('/admin/api/logout', (req, res) => { res.clearCookie(ADMIN_COOKIE, { path: '/admin' }); res.json({ ok: true }); });

app.get('/admin/api/stats', requireAdmin, async (req, res) => {
  try {
    const t = await pool.query(`SELECT
      count(*)::int AS total,
      count(*) FILTER (WHERE created_at > now() - interval '1 day')::int AS new_day,
      count(*) FILTER (WHERE created_at > now() - interval '7 days')::int AS new_week,
      count(*) FILTER (WHERE last_login_at > now() - interval '1 day')::int AS active_day,
      count(*) FILTER (WHERE banned)::int AS banned,
      coalesce(sum(balance_coins),0)::bigint AS coins,
      coalesce(sum(balance_keys),0)::bigint AS keys
      FROM users`);
    const d = await pool.query(`SELECT to_char(day,'YYYY-MM-DD') AS day, coalesce(c.n,0)::int AS n
      FROM generate_series(current_date - 13, current_date, interval '1 day') AS day
      LEFT JOIN (SELECT created_at::date AS d, count(*) AS n FROM users GROUP BY 1) c ON c.d = day::date ORDER BY day`);
    const r = t.rows[0];
    res.json({ total: r.total, newDay: r.new_day, newWeek: r.new_week, activeDay: r.active_day, banned: r.banned, coins: Number(r.coins), keys: Number(r.keys), daily: d.rows });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});

app.get('/admin/api/users', requireAdmin, async (req, res) => {
  try {
    const q = String(req.query.q || '').trim().slice(0, 64);
    const sorts = { created: 'created_at', login: 'last_login_at', coins: 'balance_coins', keys: 'balance_keys', name: 'persona_name' };
    const sort = sorts[req.query.sort] || 'created_at';
    const dir = req.query.dir === 'asc' ? 'ASC' : 'DESC';
    const page = Math.max(1, parseInt(req.query.page, 10) || 1), size = 25;
    const params = [], where = [];
    if (q) { params.push('%' + q.replace(/[%_\\]/g, '\\$&') + '%'); where.push(`(persona_name ILIKE $${params.length} OR steam_id LIKE $${params.length})`); }
    if (req.query.banned === '1') where.push('banned');
    const w = where.length ? 'WHERE ' + where.join(' AND ') : '';
    const total = (await pool.query(`SELECT count(*)::int AS n FROM users ${w}`, params)).rows[0].n;
    params.push(size, (page - 1) * size);
    const r = await pool.query(`SELECT steam_id, persona_name, avatar_url, balance_coins, balance_keys, banned, created_at, last_login_at
      FROM users ${w} ORDER BY ${sort} ${dir}, steam_id LIMIT $${params.length - 1} OFFSET $${params.length}`, params);
    res.json({ total, page, pages: Math.max(1, Math.ceil(total / size)), users: r.rows.map((u) => ({
      steamId: u.steam_id, name: u.persona_name, avatar: u.avatar_url, coins: Number(u.balance_coins), keys: Number(u.balance_keys),
      banned: u.banned, createdAt: u.created_at, lastLoginAt: u.last_login_at })) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});

app.get('/admin/api/users/:id', requireAdmin, async (req, res) => {
  try {
    const id = req.params.id;
    if (!/^\d{17}$/.test(id)) return res.status(400).json({ error: 'bad_id' });
    const u = await pool.query('SELECT * FROM users WHERE steam_id=$1', [id]);
    if (!u.rows.length) return res.status(404).json({ error: 'not_found' });
    const notes = await pool.query('SELECT id, author, body, created_at FROM user_notes WHERE steam_id=$1 ORDER BY id DESC LIMIT 100', [id]);
    const log = await pool.query('SELECT field, delta, balance_after, reason, admin, created_at FROM balance_log WHERE steam_id=$1 ORDER BY id DESC LIMIT 100', [id]);
    const x = u.rows[0];
    res.json({ user: { steamId: x.steam_id, name: x.persona_name, avatar: x.avatar_url, coins: Number(x.balance_coins), keys: Number(x.balance_keys),
      banned: x.banned, banReason: x.ban_reason, createdAt: x.created_at, lastLoginAt: x.last_login_at },
      notes: notes.rows.map((n) => ({ id: n.id, author: n.author, body: n.body, createdAt: n.created_at })),
      log: log.rows.map((l) => ({ field: l.field, delta: Number(l.delta), balanceAfter: Number(l.balance_after), reason: l.reason, admin: l.admin, createdAt: l.created_at })) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});

app.post('/admin/api/users/:id/balance', requireAdmin, adminJson, async (req, res) => {
  const id = req.params.id;
  const { field, delta, reason } = req.body || {};
  const col = { coins: 'balance_coins', keys: 'balance_keys' }[field];
  const d = num(delta);
  if (!/^\d{17}$/.test(id) || !col || !Number.isInteger(d) || d === 0 || Math.abs(d) > 1e9) return res.status(400).json({ error: 'bad_request' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const r = await client.query(`UPDATE users SET ${col} = ${col} + $1 WHERE steam_id=$2 AND ${col} + $1 >= 0 RETURNING ${col} AS bal`, [d, id]);
    if (!r.rowCount) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'not_found_or_negative' }); }
    await client.query('INSERT INTO balance_log (steam_id, field, delta, balance_after, reason, admin) VALUES ($1,$2,$3,$4,$5,$6)',
      [id, field, d, r.rows[0].bal, String(reason || '').slice(0, 200), ADMIN_LOGIN]);
    await client.query('COMMIT');
    res.json({ ok: true, balance: Number(r.rows[0].bal) });
  } catch (e) { await client.query('ROLLBACK').catch(() => {}); console.error(e); res.status(500).json({ error: 'server' }); }
  finally { client.release(); }
});

app.post('/admin/api/users/:id/ban', requireAdmin, adminJson, async (req, res) => {
  try {
    const id = req.params.id, banned = !!(req.body && req.body.banned);
    if (!/^\d{17}$/.test(id)) return res.status(400).json({ error: 'bad_id' });
    const r = await pool.query('UPDATE users SET banned=$1, ban_reason=$2 WHERE steam_id=$3', [banned, banned ? String((req.body && req.body.reason) || '').slice(0, 200) : '', id]);
    res.json({ ok: r.rowCount === 1 });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});

app.post('/admin/api/users/:id/notes', requireAdmin, adminJson, async (req, res) => {
  try {
    const id = req.params.id, body = String((req.body && req.body.body) || '').trim().slice(0, 1000);
    if (!/^\d{17}$/.test(id) || !body) return res.status(400).json({ error: 'bad_request' });
    await pool.query('INSERT INTO user_notes (steam_id, author, body) VALUES ($1,$2,$3)', [id, ADMIN_LOGIN, body]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});



/* ---------- exchange rate: 1 token = rubPerToken RUB (top-ups, skin valuation) ---------- */
async function getRate() {
  if (!pool) return 1;
  try { const r = await pool.query("SELECT value FROM settings WHERE key='rub_per_token'"); const v = parseFloat(r.rows[0] && r.rows[0].value); return v > 0 ? v : 1; } catch (e) { return 1; }
}
app.get('/api/config', async (req, res) => { res.set('Cache-Control', 'no-store'); res.json({ rubPerToken: await getRate() }); });
app.get('/admin/api/settings', requireAdmin, async (req, res) => { res.set('Cache-Control', 'no-store'); res.json({ rubPerToken: await getRate() }); });
app.put('/admin/api/settings', requireAdmin, adminJson, async (req, res) => {
  try {
    const v = parseFloat(req.body && req.body.rubPerToken);
    if (!(v > 0 && v <= 1000000)) return res.status(400).json({ error: 'bad_request' });
    await pool.query("INSERT INTO settings (key, value) VALUES ('rub_per_token', $1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value", [String(Math.round(v * 10000) / 10000)]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});

/* ---------- cases (public + admin) ---------- */
const caseUrl = (c) => (c.image_data_present ? '/api/case-img/' + c.id + '?v=' + c.image_ver : c.image);
const priceOrder = (a, b) => ((a.price == null ? -1 : a.price) - (b.price == null ? -1 : b.price)) || (a.id - b.id);

app.get('/api/cases', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    if (!pool) {
      const seed = readSeed();
      return res.json({ packs: seed.packs.map((p, i) => ({ id: i, name: p.name, showTitle: p.showTitle, cases: p.cases.map((c, k) => ({ id: k, name: c.name, price: c.price, color: c.color, image: c.image })).sort(priceOrder) })) });
    }
    const packs = (await pool.query('SELECT id, name, show_title, sort FROM case_packs ORDER BY sort, id')).rows;
    const cs = (await pool.query('SELECT id, pack_id, name, price, color, image, image_ver, (image_data IS NOT NULL) AS image_data_present FROM cases WHERE active ORDER BY id')).rows;
    res.json({ packs: packs.map((p) => ({ id: p.id, name: p.name, showTitle: p.show_title, cases: cs.filter((c) => c.pack_id === p.id).map((c) => ({ id: c.id, name: c.name, price: c.price, color: c.color, image: caseUrl(c) })).sort(priceOrder) })).filter((p) => p.cases.length) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});

app.get('/api/case-img/:id', async (req, res) => {
  try {
    if (!pool || !/^\d+$/.test(req.params.id)) return res.status(404).end();
    const r = await pool.query('SELECT image_data FROM cases WHERE id=$1', [req.params.id]);
    const buf = r.rows[0] && r.rows[0].image_data;
    if (!buf) return res.status(404).end();
    const type = buf.slice(0, 4).toString() === 'RIFF' ? 'image/webp' : buf[0] === 0x89 ? 'image/png' : 'image/jpeg';
    res.set({ 'Content-Type': type, 'Cache-Control': 'public, max-age=31536000, immutable' });
    res.send(buf);
  } catch (e) { res.status(500).end(); }
});

const caseJson = express.json({ limit: '4mb' });
const HEX = /^#[0-9a-f]{6}$/i;
function parseImage(dataUrl) {
  const m = /^data:image\/(png|webp|jpeg);base64,([A-Za-z0-9+/=]+)$/.exec(String(dataUrl || ''));
  if (!m) return null;
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length < 100 || buf.length > 2.5 * 1024 * 1024) return null;
  const ok = (m[1] === 'png' && buf[0] === 0x89 && buf[1] === 0x50) || (m[1] === 'webp' && buf.slice(0, 4).toString() === 'RIFF') || (m[1] === 'jpeg' && buf[0] === 0xff && buf[1] === 0xd8);
  return ok ? buf : null;
}
function readCase(b) {
  const name = String((b && b.name) || '').trim().slice(0, 40);
  const pack = parseInt(b && b.packId, 10);
  let price = null;
  if (b && b.price !== '' && b.price != null) { price = parseInt(b.price, 10); if (!Number.isFinite(price) || price < 0 || price > 10000000) return null; }
  const color = HEX.test(b && b.color) ? b.color : '#9db4d2';
  if (!name || !Number.isFinite(pack)) return null;
  return { name, pack, price: price || null, color, active: !(b && b.active === false) };
}
const caseRow = (c) => ({ id: c.id, packId: c.pack_id, name: c.name, price: c.price, color: c.color, image: caseUrl(c), active: c.active });

app.get('/admin/api/cases', requireAdmin, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    const packs = (await pool.query('SELECT id, name, show_title, sort FROM case_packs ORDER BY sort, id')).rows;
    const cs = (await pool.query('SELECT id, pack_id, name, price, color, image, image_ver, active, (image_data IS NOT NULL) AS image_data_present FROM cases ORDER BY id')).rows;
    res.json({ packs: packs.map((p) => ({ id: p.id, name: p.name, showTitle: p.show_title, sort: p.sort })), cases: cs.map(caseRow) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});
app.post('/admin/api/cases', requireAdmin, caseJson, async (req, res) => {
  try {
    const c = readCase(req.body), img = parseImage(req.body && req.body.imageData);
    if (!c || !img) return res.status(400).json({ error: c ? 'bad_image' : 'bad_request' });
    if (!(await pool.query('SELECT 1 FROM case_packs WHERE id=$1', [c.pack])).rowCount) return res.status(400).json({ error: 'bad_pack' });
    const r = await pool.query('INSERT INTO cases (pack_id, name, price, color, image_data, image_ver, active) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id', [c.pack, c.name, c.price, c.color, img, Date.now(), c.active]);
    res.json({ ok: true, id: r.rows[0].id });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});
app.put('/admin/api/cases/:id', requireAdmin, caseJson, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(400).json({ error: 'bad_request' });
    const c = readCase(req.body);
    if (!c) return res.status(400).json({ error: 'bad_request' });
    if (!(await pool.query('SELECT 1 FROM case_packs WHERE id=$1', [c.pack])).rowCount) return res.status(400).json({ error: 'bad_pack' });
    let r;
    if (req.body.imageData) {
      const img = parseImage(req.body.imageData);
      if (!img) return res.status(400).json({ error: 'bad_image' });
      r = await pool.query('UPDATE cases SET pack_id=$1, name=$2, price=$3, color=$4, active=$5, image_data=$6, image_ver=$7 WHERE id=$8', [c.pack, c.name, c.price, c.color, c.active, img, Date.now(), req.params.id]);
    } else {
      r = await pool.query('UPDATE cases SET pack_id=$1, name=$2, price=$3, color=$4, active=$5 WHERE id=$6', [c.pack, c.name, c.price, c.color, c.active, req.params.id]);
    }
    if (!r.rowCount) return res.status(404).json({ error: 'not_found' });
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});
app.delete('/admin/api/cases/:id', requireAdmin, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(400).json({ error: 'bad_request' });
    await pool.query('DELETE FROM cases WHERE id=$1', [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});
function readPack(b) {
  const name = String((b && b.name) || '').trim().slice(0, 40);
  const sort = parseInt(b && b.sort, 10);
  if (!name) return null;
  return { name, showTitle: !(b && b.showTitle === false), sort: Number.isFinite(sort) ? sort : 0 };
}
app.post('/admin/api/packs', requireAdmin, adminJson, async (req, res) => {
  try {
    const p = readPack(req.body);
    if (!p) return res.status(400).json({ error: 'bad_request' });
    const mx = (await pool.query('SELECT coalesce(max(sort), -1)::int AS m FROM case_packs')).rows[0].m;
    const r = await pool.query('INSERT INTO case_packs (name, show_title, sort) VALUES ($1,$2,$3) RETURNING id', [p.name, p.showTitle, mx + 1]);
    res.json({ ok: true, id: r.rows[0].id });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});
app.put('/admin/api/packs/:id', requireAdmin, adminJson, async (req, res) => {
  try {
    const p = readPack(req.body);
    if (!p || !/^\d+$/.test(req.params.id)) return res.status(400).json({ error: 'bad_request' });
    const r = await pool.query('UPDATE case_packs SET name=$1, show_title=$2, sort=$3 WHERE id=$4', [p.name, p.showTitle, p.sort, req.params.id]);
    if (!r.rowCount) return res.status(404).json({ error: 'not_found' });
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});
app.delete('/admin/api/packs/:id', requireAdmin, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(400).json({ error: 'bad_request' });
    const n = (await pool.query('SELECT count(*)::int AS n FROM cases WHERE pack_id=$1', [req.params.id])).rows[0].n;
    if (n) return res.status(409).json({ error: 'pack_not_empty' });
    await pool.query('DELETE FROM case_packs WHERE id=$1', [req.params.id]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: 'server' }); }
});

app.get('/admin', (req, res) => { res.set('Cache-Control', 'no-store'); res.sendFile(path.join(__dirname, 'admin.html')); });


/* ---------- CS2 skins catalogue (kept in memory only) ---------- */
const SKINS_URL = process.env.SKINS_URL || 'https://raw.githubusercontent.com/ByMykel/CSGO-API/main/public/api/en/skins.json';
const SKINS_REFRESH_MS = 12 * 36e5;
const skinStore = { list: [], byId: new Map(), meta: null, updatedAt: null, error: null };

function compactSkin(x) {
  return {
    id: x.id,
    name: x.name,
    weapon: x.weapon && x.weapon.name || '',
    category: x.category && x.category.name || '',
    pattern: x.pattern && x.pattern.name || '',
    rarity: x.rarity ? { name: x.rarity.name, color: x.rarity.color } : null,
    minFloat: x.min_float, maxFloat: x.max_float,
    stattrak: !!x.stattrak, souvenir: !!x.souvenir,
    wears: (x.wears || []).map((w) => w.name),
    collections: (x.collections || []).map((c) => c.name),
    crates: (x.crates || []).map((c) => ({ id: c.id, name: c.name })),
    image: x.image || ''
  };
}
function countBy(list, fn) {
  const m = {};
  for (const it of list) { const k = fn(it) || '—'; m[k] = (m[k] || 0) + 1; }
  return m;
}
async function loadSkins() {
  try {
    const r = await fetch(SKINS_URL, { signal: AbortSignal.timeout(90000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const raw = await r.json();
    if (!Array.isArray(raw) || !raw.length) throw new Error('unexpected format');
    const list = raw.map(compactSkin);
    skinStore.list = list;
    skinStore.byId = new Map(list.map((x) => [x.id, x]));
    skinStore.meta = {
      total: list.length,
      byRarity: countBy(list, (x) => x.rarity && x.rarity.name),
      byCategory: countBy(list, (x) => x.category),
      byWeapon: countBy(list, (x) => x.weapon),
      stattrak: list.filter((x) => x.stattrak).length,
      souvenir: list.filter((x) => x.souvenir).length,
      crates: new Set(list.flatMap((x) => x.crates.map((c) => c.id))).size,
      collections: new Set(list.flatMap((x) => x.collections)).size
    };
    skinStore.updatedAt = new Date().toISOString();
    skinStore.error = null;
    console.log('Skins loaded: ' + list.length);
    setTimeout(loadSkins, SKINS_REFRESH_MS).unref();
  } catch (e) {
    skinStore.error = e.message;
    console.warn('Skins load failed:', e.message);
    setTimeout(loadSkins, 10 * 60 * 1000).unref();
  }
}

app.get('/api/skins/meta', (req, res) => {
  res.set('Cache-Control', 'public, max-age=300');
  res.json({ loaded: skinStore.list.length > 0, updatedAt: skinStore.updatedAt, error: skinStore.error, meta: skinStore.meta });
});

app.get('/api/skins', (req, res) => {
  if (!skinStore.list.length) return res.status(503).json({ error: 'skins_not_loaded', detail: skinStore.error });
  const q = String(req.query.q || '').trim().toLowerCase().slice(0, 64);
  const rarity = String(req.query.rarity || '').toLowerCase();
  const category = String(req.query.category || '').toLowerCase();
  const weapon = String(req.query.weapon || '').toLowerCase();
  const crate = String(req.query.crate || '').toLowerCase();
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 24));
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const out = skinStore.list.filter((x) =>
    (!q || x.name.toLowerCase().includes(q)) &&
    (!rarity || (x.rarity && x.rarity.name.toLowerCase() === rarity)) &&
    (!category || x.category.toLowerCase() === category) &&
    (!weapon || x.weapon.toLowerCase() === weapon) &&
    (!crate || x.crates.some((c) => c.name.toLowerCase() === crate)));
  res.set('Cache-Control', 'public, max-age=300');
  res.json({ total: out.length, page, pages: Math.max(1, Math.ceil(out.length / limit)), skins: out.slice((page - 1) * limit, page * limit) });
});

app.get('/api/skins/:id', (req, res) => {
  const x = skinStore.byId.get(req.params.id);
  if (!x) return res.status(404).json({ error: 'not_found' });
  res.set('Cache-Control', 'public, max-age=300');
  res.json(x);
});


/* admin: skins database browser + PNG download (protected) */
function filterSkins(q) {
  const t = String(q.q || '').trim().toLowerCase().slice(0, 64);
  const rarity = String(q.rarity || '').toLowerCase();
  const category = String(q.category || '').toLowerCase();
  const weapon = String(q.weapon || '').toLowerCase();
  return skinStore.list.filter((x) =>
    (!t || x.name.toLowerCase().includes(t)) &&
    (!rarity || (x.rarity && x.rarity.name.toLowerCase() === rarity)) &&
    (!category || x.category.toLowerCase() === category) &&
    (!weapon || x.weapon.toLowerCase() === weapon));
}
app.get('/admin/api/skins/filters', requireAdminOnly, (req, res) => {
  res.set('Cache-Control', 'no-store');
  const m = skinStore.meta;
  res.json({ loaded: !!m, total: m ? m.total : 0, rarities: m ? Object.keys(m.byRarity).sort() : [], categories: m ? Object.keys(m.byCategory).sort() : [], weapons: m ? Object.keys(m.byWeapon).sort() : [] });
});
app.get('/admin/api/skins', requireAdminOnly, (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!skinStore.list.length) return res.status(503).json({ error: 'skins_not_loaded' });
  const limit = Math.min(60, Math.max(1, parseInt(req.query.limit, 10) || 30));
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const out = filterSkins(req.query);
  res.json({ total: out.length, page, pages: Math.max(1, Math.ceil(out.length / limit)), skins: out.slice((page - 1) * limit, page * limit) });
});
app.get('/admin/api/skins/:id/png', requireAdminOnly, async (req, res) => {
  const x = skinStore.byId.get(req.params.id);
  if (!x || !/^https:\/\/community\.(akamai|cloudflare)\.steamstatic\.com\/economy\/image\//.test(x.image)) return res.status(404).json({ error: 'not_found' });
  const big = req.query.size === '1024';
  try {
    const r = await fetch(x.image + (big ? '/1024fx768f' : ''), { signal: AbortSignal.timeout(20000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const buf = Buffer.from(await r.arrayBuffer());
    const fname = x.name.replace(/[^a-z0-9]+/gi, '_').replace(/^_|_$/g, '') + (big ? '_1024' : '_512') + '.png';
    res.set({ 'Content-Type': 'image/png', 'Cache-Control': 'no-store', 'Content-Disposition': 'attachment; filename="' + fname + '"' });
    res.send(buf);
  } catch (e) { res.status(502).json({ error: 'image_fetch_failed' }); }
});


/* ---------- upgrade catalogue: skins with demo prices in tokens (deterministic per skin) ---------- */
const BASE_PRICE = { 'Consumer Grade': 8, 'Industrial Grade': 20, 'Mil-Spec Grade': 60, 'Restricted': 250, 'Classified': 1200, 'Covert': 5500, 'Extraordinary': 12000, 'Contraband': 40000 };
const WEAR_K = { 'Factory New': 1.4, 'Minimal Wear': 1.15, 'Field-Tested': 1, 'Well-Worn': .8, 'Battle-Scarred': .65 };
const WEAR_SHORT = { 'Factory New': 'FN', 'Minimal Wear': 'MW', 'Field-Tested': 'FT', 'Well-Worn': 'WW', 'Battle-Scarred': 'BS' };
let upCache = { at: null, list: [] };
function upgradeItems() {
  if (upCache.at === skinStore.updatedAt) return upCache.list;
  upCache = { at: skinStore.updatedAt, list: skinStore.list.filter((x) => x.image && x.category !== 'Equipment').map((x) => {
    const h = crypto.createHash('md5').update(x.id).digest();
    const wears = x.wears && x.wears.length ? x.wears : ['Field-Tested'];
    const wear = wears[h[0] % wears.length];
    const base = BASE_PRICE[x.rarity && x.rarity.name] || 30;
    const price = Math.max(0.5, Math.round(base * (0.5 + (h[1] * 256 + h[2]) / 65535 * 1.5) * (WEAR_K[wear] || 1) * 100) / 100);
    return { id: x.id, weapon: x.weapon || x.category, name: x.pattern || x.name, full: x.name, wear: WEAR_SHORT[wear] || '', price, color: x.rarity ? x.rarity.color : '#8847ff', image: x.image };
  }) };
  return upCache.list;
}
app.get('/api/upgrade/items', (req, res) => {
  if (!skinStore.list.length) return res.status(503).json({ error: 'skins_not_loaded' });
  const q = String(req.query.q || '').trim().toLowerCase().slice(0, 64);
  const min = parseFloat(req.query.min), max = parseFloat(req.query.max);
  const desc = req.query.sort === 'desc';
  const limit = Math.min(48, Math.max(1, parseInt(req.query.limit, 10) || 12));
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const out = upgradeItems().filter((x) => (!q || x.full.toLowerCase().includes(q)) && !(min >= 0 && x.price < min) && !(max >= 0 && x.price > max))
    .sort((a, b) => (desc ? b.price - a.price : a.price - b.price) || (a.id < b.id ? -1 : 1));
  res.json({ total: out.length, page, pages: Math.max(1, Math.ceil(out.length / limit)), items: out.slice((page - 1) * limit, page * limit) });
});

/* demo live feed: random skins weighted by rarity (real drops will replace this later) */
const RARITY_WEIGHT = { 'Consumer Grade': 20, 'Industrial Grade': 18, 'Mil-Spec Grade': 30, 'Restricted': 18, 'Classified': 8, 'Covert': 4, 'Extraordinary': 1.5, 'Contraband': 0.2 };
app.get('/api/live', (req, res) => {
  if (!skinStore.list.length) return res.status(503).json({ error: 'skins_not_loaded' });
  const count = Math.min(40, Math.max(1, parseInt(req.query.count, 10) || 1));
  const pool = skinStore.list.filter((x) => x.image && x.category !== 'Equipment');
  const w = pool.map((x) => RARITY_WEIGHT[x.rarity && x.rarity.name] || 1);
  const total = w.reduce((a, b) => a + b, 0);
  const drops = [];
  for (let i = 0; i < count; i++) {
    let r = Math.random() * total, k = 0;
    while (k < pool.length - 1 && (r -= w[k]) > 0) k++;
    const x = pool[k];
    drops.push({ id: x.id, name: x.pattern || x.name, full: x.name, image: x.image, color: x.rarity ? x.rarity.color : '#8847ff', rarity: x.rarity ? x.rarity.name : '' });
  }
  res.set('Cache-Control', 'no-store');
  res.json({ drops });
});

app.get('/', (req, res) => { res.set('Cache-Control', 'no-cache'); res.sendFile(path.join(__dirname, 'index.html')); });
/* online counter: every open tab pings with a random id; counted while it pinged in the last 70 s */
const seen = new Map();
app.get('/api/ping', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const id = String(req.query.id || '');
  const now = Date.now();
  if (/^[a-z0-9]{8,40}$/i.test(id)) seen.set(id, now);
  if (seen.size > 5000 || Math.random() < 0.05) for (const [k, t] of seen) if (now - t > 70000) seen.delete(k);
  let n = 0;
  for (const t of seen.values()) if (now - t <= 70000) n++;
  res.json({ online: n });
});

app.get('/scenes', (req, res) => { res.set('Cache-Control', 'no-cache'); res.sendFile(path.join(__dirname, 'scenes.html')); });
app.get('/logos.html', (req, res) => res.sendFile(path.join(__dirname, 'logos.html')));
app.use('/assets', express.static(path.join(__dirname, 'assets'), { maxAge: 0, etag: true }));

initDb()
  .catch((e) => console.error('DB init failed:', e.message))
  .finally(() => app.listen(PORT, () => { console.log('Listening on ' + PORT); loadSkins(); }));
