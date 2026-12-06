/** Client HTTP : JSON uniquement, cookie de session HttpOnly envoyé automatiquement, jeton CSRF en en-tête. */
let csrfToken = null;
export const setCsrf = (t) => { csrfToken = t; };

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: 'same-origin', cache: 'no-store', redirect: 'error' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  if (csrfToken && method !== 'GET') opts.headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch('/api' + path, opts);
  let data = null;
  try { data = await res.json(); } catch { /* corps vide */ }
  if (!res.ok) throw new ApiError(res.status, (data && data.error) || `Erreur ${res.status}`);
  return data;
}
