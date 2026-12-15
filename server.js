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
  if (req.query.popup === '1') res.cookie('dc_popup', '1', { httpOnly: true, sameSite: 'lax', secure: req.secure, maxAge: 10 * 60 * 1000, path: '/' });
  else res.clearCookie('dc_popup', { path: '/' });
  res.redirect('https://steamcommunity.com/openid/login?' + q);
});

app.get('/auth/steam/return', async (req, res) => {
  try {
    if (!pool) return res.status(503).send('Database is not configured');
    const q = req.query;
    if (q['openid.mode'] !== 'id_res') return res.redirect('/');
    const popup = getCookie(req, 'dc_popup') === '1';
    res.clearCookie('dc_popup', { path: '/' });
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
    const p = await fetchProfile(steamId);
    await pool.query(
      `INSERT INTO users (steam_id, persona_name, avatar_url) VALUES ($1,$2,$3)
       ON CONFLICT (steam_id) DO UPDATE SET persona_name=EXCLUDED.persona_name, avatar_url=EXCLUDED.avatar_url, last_login_at=now()`,
      [steamId, p.name, p.avatar]
    );
    setSession(req, res, steamId);
    if (popup) {
      const target = JSON.stringify(origin(req));
      return res.type('html').send('<!DOCTYPE html><meta charset="utf-8"><title>DUST CASE</title>' +
        '<body style="background:#0d0d0f;color:#fff;font-family:Arial,sans-serif;display:grid;place-items:center;height:100vh;margin:0">' +
        '<p>Вход выполнен. Это окно закроется автоматически.</p>' +
        '<script>try{window.opener&&window.opener.postMessage({type:"steam-login"},' + target + ')}catch(e){}window.close();setTimeout(function(){location.href="/"},1500)</script>');
    }
    res.redirect('/');
  } catch (e) {
    console.error('steam return error:', e);
    res.status(500).send('Login error');
  }
});

app.get('/api/me', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const id = readToken(getCookie(req, COOKIE));
  if (!id || !pool) return res.json({ user: null });
  try {
    const r = await pool.query('SELECT steam_id, persona_name, avatar_url, balance_coins, balance_keys FROM users WHERE steam_id=$1', [id]);
    if (!r.rows.length) return res.json({ user: null });
    const u = r.rows[0];
    res.json({ user: { steamId: u.steam_id, name: u.persona_name, avatar: u.avatar_url, coins: Number(u.balance_coins), keys: Number(u.balance_keys) } });
  } catch (e) { console.error(e); res.json({ user: null }); }
});

app.post('/auth/logout', (req, res) => {
  res.clearCookie(COOKIE, { path: '/' });
  res.json({ ok: true });
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/logos.html', (req, res) => res.sendFile(path.join(__dirname, 'logos.html')));
app.use('/assets', express.static(path.join(__dirname, 'assets'), { maxAge: '1h' }));

initDb()
  .catch((e) => console.error('DB init failed:', e.message))
  .finally(() => app.listen(PORT, () => console.log('Listening on ' + PORT)));
