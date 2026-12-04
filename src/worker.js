// CollabCupido: static site + private panel API at /panel/api/*.
// The panel password lives in the Worker secret PANEL_CLAVE (set in the Cloudflare dashboard), never in this repo.
// Data lives in one SQLite-backed Durable Object (PanelStore), as JSON documents keyed "<collection>:<id>".

const COLS = new Set(['creadores', 'marcas', 'campanas', 'ajustes']);
const ID_RE = /^[A-Za-z0-9_-]{1,40}$/;
const COOKIE = 'cc_panel';
const MAX_AGE = 60 * 60 * 24 * 30; // 30 days
const MAX_TRIES = 8; // login attempts per IP per 15 minutes

const enc = new TextEncoder();
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });

async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', k, enc.encode(msg));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function sameText(a, b) {
  const [x, y] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(a)), crypto.subtle.digest('SHA-256', enc.encode(b))]);
  return crypto.subtle.timingSafeEqual(x, y);
}
function readCookie(req) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([^;]+)'));
  return m ? m[1] : '';
}
async function authed(req, env) {
  const tok = readCookie(req);
  const [exp, sig] = tok.split('.');
  if (!exp || !sig || Number(exp) < Date.now() / 1000) return false;
  return sameText(sig, await hmac(env.PANEL_CLAVE, 'panel.' + exp));
}
const store = (env) => env.PANEL.get(env.PANEL.idFromName('principal'));

async function api(req, env, url) {
  if (!env.PANEL_CLAVE) return json({ error: 'Falta configurar la clave del panel en Cloudflare (secreto PANEL_CLAVE).' }, 503);
  const path = url.pathname.replace(/^\/panel\/api\/?/, '');
  const db = store(env);

  if (path === 'login' && req.method === 'POST') {
    const ip = req.headers.get('cf-connecting-ip') || 'desconocida';
    const { n } = await (await db.fetch('https://store/rl', { method: 'POST', body: JSON.stringify({ ip }) })).json();
    if (n > MAX_TRIES) return json({ error: 'Demasiados intentos. Espera 15 minutos.' }, 429);
    let clave = '';
    try { clave = String((await req.json()).clave || ''); } catch {}
    if (!clave || !(await sameText(clave, env.PANEL_CLAVE))) return json({ error: 'Clave incorrecta.' }, 401);
    await db.fetch('https://store/rl-reset', { method: 'POST', body: JSON.stringify({ ip }) });
    const exp = Math.floor(Date.now() / 1000) + MAX_AGE;
    const tok = exp + '.' + (await hmac(env.PANEL_CLAVE, 'panel.' + exp));
    return json({ ok: true }, 200, { 'set-cookie': `${COOKIE}=${tok}; Path=/panel; HttpOnly; Secure; SameSite=Strict; Max-Age=${MAX_AGE}` });
  }
  if (path === 'logout' && req.method === 'POST') {
    return json({ ok: true }, 200, { 'set-cookie': `${COOKIE}=; Path=/panel; HttpOnly; Secure; SameSite=Strict; Max-Age=0` });
  }

  if (!(await authed(req, env))) return json({ error: 'Sesión cerrada.' }, 401);
  // writes must carry this header: a page on another site cannot send it, so cross-site requests fail
  if (req.method !== 'GET' && req.headers.get('x-panel') !== '1') return json({ error: 'Solicitud no válida.' }, 400);

  if (path === 'data' && req.method === 'GET') return db.fetch('https://store/all');

  const m = path.match(/^doc\/([a-z]+)\/([A-Za-z0-9_-]+)$/);
  if (m && COLS.has(m[1]) && ID_RE.test(m[2])) {
    const key = m[1] + ':' + m[2];
    if (req.method === 'PUT') {
      const text = await req.text();
      if (text.length > 100000) return json({ error: 'Registro demasiado grande.' }, 413);
      let val; try { val = JSON.parse(text); } catch { return json({ error: 'Datos no válidos.' }, 400); }
      if (!val || typeof val !== 'object' || Array.isArray(val)) return json({ error: 'Datos no válidos.' }, 400);
      delete val.id;
      await db.fetch('https://store/put', { method: 'POST', body: JSON.stringify({ key, val }) });
      return json({ ok: true });
    }
    if (req.method === 'DELETE') {
      await db.fetch('https://store/del', { method: 'POST', body: JSON.stringify({ key }) });
      return json({ ok: true });
    }
  }
  return json({ error: 'No encontrado.' }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith('/panel/api/')) return api(req, env, url);
    return env.ASSETS.fetch(req);
  },
};

export class PanelStore {
  constructor(ctx, env) { this.ctx = ctx; this.env = env; }
  async fetch(req) {
    const s = this.ctx.storage, p = new URL(req.url).pathname;
    if (p === '/all') {
      const out = { creadores: [], marcas: [], campanas: [], ajustes: {} };
      for (const [k, v] of await s.list()) {
        const i = k.indexOf(':'), col = k.slice(0, i), id = k.slice(i + 1);
        if (col === 'ajustes') out.ajustes[id] = v;
        else if (Array.isArray(out[col])) out[col].push({ ...v, id });
      }
      return new Response(JSON.stringify(out), { headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
    }
    const body = await req.json();
    if (p === '/put') { await s.put(body.key, body.val); return new Response('ok'); }
    if (p === '/del') { await s.delete(body.key); return new Response('ok'); }
    if (p === '/rl' || p === '/rl-reset') {
      const k = 'rl:' + body.ip, now = Date.now();
      if (p === '/rl-reset') { await s.delete(k); return new Response('{}'); }
      let r = (await s.get(k)) || { n: 0, t: now };
      if (now - r.t > 15 * 60 * 1000) r = { n: 0, t: now };
      r.n++; await s.put(k, r);
      return new Response(JSON.stringify({ n: r.n }));
    }
    return new Response('not found', { status: 404 });
  }
}
