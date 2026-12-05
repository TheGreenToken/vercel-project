/* Shared site shell — auth bar, session handling, toast fallback.
   Loaded by every standalone tool site so each tool page is a complete,
   self-contained website with login/logout and consistent feedback. */
(function () {
  'use strict';

  const AUTH_KEY  = 'mono_auth_token';
  const AVATAR_RE = /^https:\/\/(avatars\.githubusercontent\.com|cdn\.discordapp\.com)\//;
  const CTRL_RE   = /[^\x20-\x7E]/g;

  function sanitize(str, max) {
    if (str === null || str === undefined) return '';
    return String(str).replace(CTRL_RE, '').slice(0, max || 512);
  }

  function safeAvatar(url) {
    if (!url || !AVATAR_RE.test(String(url))) return '';
    return String(url);
  }

  function getAuthToken() {
    try { return localStorage.getItem(AUTH_KEY) || ''; } catch { return ''; }
  }
  function setAuthToken(token) {
    try {
      if (token) localStorage.setItem(AUTH_KEY, String(token));
      else localStorage.removeItem(AUTH_KEY);
    } catch {}
  }

  function showToast(msg) {
    const t = document.createElement('div');
    t.textContent = sanitize(msg, 100);
    Object.assign(t.style, {
      position: 'fixed', bottom: '80px', left: '50%', transform: 'translateX(-50%)',
      background: '#111111', color: '#ffffff', padding: '10px 20px',
      fontFamily: 'IBM Plex Mono, monospace', fontSize: '0.66rem',
      border: '1px solid rgba(255,255,255,0.25)', zIndex: '10000',
      letterSpacing: '0.04em', pointerEvents: 'none',
      maxWidth: '90vw', textAlign: 'center',
    });
    document.body.appendChild(t);
    setTimeout(function () { if (t.parentNode) t.parentNode.removeChild(t); }, 2000);
  }

  function setAuthUI(user) {
    const loginBtn  = document.getElementById('loginBtn');
    const userWrap  = document.getElementById('authUser');
    const avatar    = document.getElementById('authAvatar');
    const nameEl    = document.getElementById('authName');
    if (user) {
      if (loginBtn) loginBtn.hidden = true;
      if (userWrap) userWrap.classList.add('visible');
      if (avatar) {
        avatar.onerror = function () { avatar.style.visibility = 'hidden'; };
        avatar.onload  = function () { avatar.style.visibility = 'visible'; };
        const src = safeAvatar(user.avatar);
        if (src) { avatar.style.visibility = 'visible'; avatar.src = src; }
        else { avatar.removeAttribute('src'); avatar.style.visibility = 'hidden'; }
        avatar.alt = '';
      }
      if (nameEl) nameEl.textContent = sanitize(user.username || user.handle || 'User', 100);
    } else {
      if (loginBtn) loginBtn.hidden = false;
      if (userWrap) userWrap.classList.remove('visible');
      if (avatar) avatar.removeAttribute('src');
      if (nameEl) nameEl.textContent = '';
    }
  }

  async function refreshAuth() {
    try {
      const res = await fetch('/api/auth/me', { credentials: 'include' });
      const data = await res.json().catch(() => ({}));
      if (data && data.authenticated && data.user) {
        if (data.token) setAuthToken(data.token);
        setAuthUI(data.user);
      } else {
        setAuthToken('');
        setAuthUI(null);
      }
    } catch {
      setAuthToken('');
      setAuthUI(null);
    }
  }

  async function doLogout() {
    try {
      const token = getAuthToken();
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers: token ? { 'X-Session-Token': token } : {},
      });
    } catch {}
    setAuthToken('');
    setAuthUI(null);
    showToast('Logged out');
  }

  function handleAuthCallbackParams() {
    const params = new URLSearchParams(window.location.search);
    const err = params.get('auth_error');
    const ok  = params.get('auth');
    if (err) showToast('Login failed: ' + sanitize(err, 60));
    if (ok === 'ok') showToast('Logged in with Discord');
    if (err || ok) {
      params.delete('auth_error');
      params.delete('auth');
      const next = window.location.pathname + (params.toString() ? '?' + params.toString() : '') + window.location.hash;
      window.history.replaceState({}, '', next);
    }
  }

  window.addEventListener('DOMContentLoaded', function () {
    handleAuthCallbackParams();
    refreshAuth();
    document.getElementById('loginBtn')?.addEventListener('click', function () {
      const next = encodeURIComponent(window.location.pathname);
      window.location.href = '/api/auth/login?next=' + next;
    });
    document.getElementById('logoutBtn')?.addEventListener('click', doLogout);
  });
})();
