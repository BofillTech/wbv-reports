/*
 * wbv-auth.js - Supabase Auth sign-in for the White Bay Villas report pages (TRANSITION BUILD).
 *
 * How it works
 *  - The "Access code" box is now the PASSWORD for a shared Supabase viewer account. The viewer's
 *    email is a fixed, non-secret constant (set by each page in WBVAuth.init). No passphrase is stored in code.
 *  - After sign-in the session (access + refresh token) is kept in localStorage, refreshed automatically,
 *    and every Supabase request is sent with the user's access token.
 *  - TRANSITION ONLY: if there is no session, requests still go out with the public anon key and the old
 *    in-page access code is still accepted (see the TRANSITION-FALLBACK blocks in the pages). Both are removed
 *    in the "revoke anon" step (see WBV-REVOKE.sql), after which only a real sign-in can read data.
 *
 * Copied/adapted from wbv-leads-dashboard (signIn / refresh / 401-retry pattern).
 */
(function () {
  var cfg = null;
  var lastError = '';

  function init(c) { cfg = c; } // {url, anon, email, scope}
  function key() { return 'wbv_oyxy_session_' + cfg.scope; }
  function load() { try { return JSON.parse(localStorage.getItem(key())); } catch (e) { return null; } }
  function save(s) {
    if (!s.expires_at) s.expires_at = Math.floor(Date.now() / 1000) + (s.expires_in || 3600);
    localStorage.setItem(key(), JSON.stringify(s));
    return s;
  }
  function clear() { try { localStorage.removeItem(key()); } catch (e) {} }
  function fresh(s) { return !!(s && s.access_token && s.expires_at && s.expires_at * 1000 > Date.now() + 30000); }
  function hasSession() { var s = load(); return !!(s && s.refresh_token); }

  async function signIn(password) {
    var r = await fetch(cfg.url + '/auth/v1/token?grant_type=password', {
      method: 'POST',
      headers: { apikey: cfg.anon, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: cfg.email, password: password })
    });
    var d = {};
    try { d = await r.json(); } catch (e) {}
    if (!r.ok) { lastError = d.error_description || d.msg || d.message || 'Sign-in failed'; throw new Error(lastError); }
    return save(d);
  }

  async function refresh() {
    var s = load();
    if (!s || !s.refresh_token) throw new Error('no session');
    var r = await fetch(cfg.url + '/auth/v1/token?grant_type=refresh_token', {
      method: 'POST',
      headers: { apikey: cfg.anon, 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: s.refresh_token })
    });
    var d = {};
    try { d = await r.json(); } catch (e) {}
    if (!r.ok) { clear(); throw new Error('refresh failed'); }
    return save(d);
  }

  async function token() {
    var s = load();
    if (!s) return null;
    if (fresh(s)) return s.access_token;
    try { return (await refresh()).access_token; } catch (e) { return null; }
  }

  // Headers for a Supabase call: user's access token when signed in,
  // public anon key otherwise (TRANSITION-FALLBACK: remove the anon branch in the revoke step).
  async function authHeaders(extra) {
    var t = await token();
    var h = {};
    var k;
    if (extra) for (k in extra) h[k] = extra[k];
    h.apikey = cfg.anon;
    h.Authorization = 'Bearer ' + (t || cfg.anon);
    return h;
  }

  // Drop-in replacement for fetch() on Supabase URLs: overrides apikey/Authorization, retries once on 401.
  async function sfetch(url, opts) {
    opts = opts || {};
    var o = {};
    for (var k in opts) o[k] = opts[k];
    o.headers = await authHeaders(opts.headers);
    var r = await fetch(url, o);
    if (r.status === 401 && hasSession()) {
      try { await refresh(); o.headers = await authHeaders(opts.headers); r = await fetch(url, o); } catch (e) {}
    }
    return r;
  }

  // Try to unlock the page with what the user typed.
  //   resolves 'session' : signed in to Supabase (the real gate)
  //   resolves 'legacy'  : TRANSITION-FALLBACK only, old in-page code matched (anon access; removed later)
  //   resolves ''        : wrong code
  async function unlock(code, legacyCode) {
    try { await signIn(code); return 'session'; } catch (e) { /* fall through */ }
    // TRANSITION-FALLBACK (remove in the revoke step): old shared code keeps working until the viewer user exists.
    if (legacyCode && code === legacyCode) return 'legacy';
    return '';
  }

  function signOut() { clear(); try { localStorage.removeItem('wbv_rev'); } catch (e) {} location.reload(); }

  window.WBVAuth = { init: init, signIn: signIn, refresh: refresh, token: token, hasSession: hasSession,
    headers: authHeaders, fetch: sfetch, unlock: unlock, signOut: signOut, lastError: function () { return lastError; } };
})();
