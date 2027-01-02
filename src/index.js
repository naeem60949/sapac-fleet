// Cloudflare Worker: serves the dashboard files (static assets) and a small API
// that stores the shared equipment list in KV.
//
//   GET  /api/meta   -> {v, list, count}      small, polled by every open dashboard
//   GET  /api/data   -> {v, list, rows}       the current shared list
//   POST /api/login  -> {ok:true}             checks the editor password
//   POST /api/data   -> {ok, v, count}        saves a new list (editor password required)
//
// Bindings: DASH (KV namespace), EDITOR_PASSWORD (secret), ASSETS (the public/ folder).

const HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
};
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: HEADERS });

const MAX_BODY_BYTES = 15 * 1024 * 1024;
const MAX_ROWS = 100000;
const ROW_LENGTH = 25;

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}

// Compares two strings without leaking where they differ.
async function sameSecret(a, b) {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

async function isEditor(request, env) {
  const header = request.headers.get('authorization') || '';
  const given = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!env.EDITOR_PASSWORD || !given) return false;
  const ok = await sameSecret(given, String(env.EDITOR_PASSWORD).trim());
  if (!ok) await new Promise((resolve) => setTimeout(resolve, 700)); // slows down guessing
  return ok;
}

function validList(body) {
  if (!body || typeof body !== 'object') return 'Body must be a JSON object.';
  if (typeof body.list !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(body.list)) return 'list must be a date like 2026-12-06.';
  if (!Array.isArray(body.rows) || body.rows.length < 1 || body.rows.length > MAX_ROWS) return 'rows must be a non-empty array.';
  for (const row of body.rows) {
    if (!Array.isArray(row) || row.length < ROW_LENGTH) return 'Each row must be an array of ' + ROW_LENGTH + ' values.';
    if (typeof row[0] !== 'number' || typeof row[6] !== 'string') return 'Row code must be a number and status a string.';
  }
  if (body.bdDate !== undefined && body.bdDate !== '' && (typeof body.bdDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(body.bdDate))) return 'bdDate must be a date like 2026-12-06.';
  if (body.bd !== undefined) {
    if (!Array.isArray(body.bd) || body.bd.length > 50000) return 'bd must be an array.';
    for (const row of body.bd) {
      if (!Array.isArray(row) || row.length < 16 || typeof row[1] !== 'number') return 'Each breakdown row must be an array of 16 values.';
    }
  }
  if (body.rent !== undefined) {
    if (!Array.isArray(body.rent) || body.rent.length > 100000) return 'rent must be an array.';
    for (const row of body.rent) {
      if (!Array.isArray(row) || row.length < 16 || typeof row[4] !== 'number') return 'Each rent row must be an array of 16 values.';
    }
  }
  return '';
}

function validHist(h) {
  if (!Array.isArray(h) || h.length < 1 || h.length > 600) return 'history must be a list of 1 to 600 snapshots.';
  for (const x of h) if (!x || typeof x !== 'object' || typeof x.d !== 'string' || x.d.length > 12 || typeof x.n !== 'number') return 'Each snapshot needs a date and a count.';
  return '';
}
function validYtd(y) {
  if (!y || typeof y !== 'object' || !Array.isArray(y.d) || y.d.length !== 5 || !Array.isArray(y.r) || y.r.length < 1 || y.r.length > 200000) return 'ytd must hold five lists and a row array.';
  for (const l of y.d) if (!Array.isArray(l)) return 'ytd lists are invalid.';
  for (const row of y.r) {
    if (!Array.isArray(row) || row.length < 16 || typeof row[4] !== 'number') return 'Each ytd row must be an array of 16 values.';
  }
  return '';
}

async function handleApi(request, env, url) {
  if (url.pathname === '/api/health') {
    return json({ kvBinding: !!env.DASH, passwordSet: !!(env.EDITOR_PASSWORD && String(env.EDITOR_PASSWORD).trim()), assets: !!env.ASSETS });
  }
  if (!env.DASH) return json({ error: 'The KV binding named DASH is missing.' }, 503);
  const path = url.pathname;
  const method = request.method;

  if (path === '/api/meta' && method === 'GET') {
    return json((await env.DASH.get('meta', 'json')) || {});
  }
  if (path === '/api/hist' && method === 'GET') {
    const text = await env.DASH.get('hist');
    return text ? new Response(text, { headers: HEADERS }) : json({});
  }
  if (path === '/api/ytd' && method === 'GET') {
    const text = await env.DASH.get('ytd');
    return text ? new Response(text, { headers: HEADERS }) : json({});
  }
  if (path === '/api/data' && method === 'GET') {
    const text = await env.DASH.get('data');
    return text ? new Response(text, { headers: HEADERS }) : json({});
  }
  if ((path === '/api/login' || path === '/api/data' || path === '/api/ytd' || path === '/api/hist') && method === 'POST' && !env.EDITOR_PASSWORD) {
    return json({ error: 'EDITOR_PASSWORD is not set.' }, 503);
  }
  if (path === '/api/login' && method === 'POST') {
    return (await isEditor(request, env)) ? json({ ok: true }) : json({ error: 'Wrong password.' }, 401);
  }
  if (path === '/api/data' && method === 'POST') {
    if (!(await isEditor(request, env))) return json({ error: 'Wrong password.' }, 401);
    const length = Number(request.headers.get('content-length') || 0);
    if (length > MAX_BODY_BYTES) return json({ error: 'The file is too large.' }, 413);
    let body;
    try { body = await request.json(); } catch (e) { return json({ error: 'The body is not valid JSON.' }, 400); }
    const problem = validList(body);
    if (problem) return json({ error: problem }, 400);
    const v = String(Date.now());
    const prev = (await env.DASH.get('meta', 'json')) || {};
    await env.DASH.put('data', JSON.stringify({ v, list: body.list, rows: body.rows, bd: body.bd || [], bdDate: body.bdDate || '', rent: body.rent || [] }));
    await env.DASH.put('meta', JSON.stringify({ v, list: body.list, count: body.rows.length, bdCount: (body.bd || []).length, rentCount: (body.rent || []).length, ytdV: prev.ytdV || '', ytdCount: prev.ytdCount || 0, hV: prev.hV || '', updated: new Date().toISOString() }));
    return json({ ok: true, v, count: body.rows.length });
  }
  if (path === '/api/ytd' && method === 'POST') {
    if (!(await isEditor(request, env))) return json({ error: 'Wrong password.' }, 401);
    const length = Number(request.headers.get('content-length') || 0);
    if (length > MAX_BODY_BYTES) return json({ error: 'The file is too large.' }, 413);
    let body;
    try { body = await request.json(); } catch (e) { return json({ error: 'The body is not valid JSON.' }, 400); }
    const problem = validYtd(body);
    if (problem) return json({ error: problem }, 400);
    const yv = String(Date.now());
    await env.DASH.put('ytd', JSON.stringify({ yv, d: body.d, r: body.r }));
    const meta = (await env.DASH.get('meta', 'json')) || {};
    await env.DASH.put('meta', JSON.stringify({ ...meta, ytdV: yv, ytdCount: body.r.length }));
    return json({ ok: true, yv, count: body.r.length });
  }
  if (path === '/api/hist' && method === 'POST') {
    if (!(await isEditor(request, env))) return json({ error: 'Wrong password.' }, 401);
    const length = Number(request.headers.get('content-length') || 0);
    if (length > MAX_BODY_BYTES) return json({ error: 'The file is too large.' }, 413);
    let body;
    try { body = await request.json(); } catch (e) { return json({ error: 'The body is not valid JSON.' }, 400); }
    const problem = validHist(body.h);
    if (problem) return json({ error: problem }, 400);
    const hV = String(Date.now());
    await env.DASH.put('hist', JSON.stringify({ hV, h: body.h }));
    const meta = (await env.DASH.get('meta', 'json')) || {};
    await env.DASH.put('meta', JSON.stringify({ ...meta, hV }));
    return json({ ok: true, hV, count: body.h.length });
  }
  return json({ error: 'Not found.' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) return handleApi(request, env, url);
    return env.ASSETS.fetch(request);
  },
};
