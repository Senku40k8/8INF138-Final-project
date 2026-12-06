'use strict';
/**
 * Middlewares de sécurité HTTP.
 */
const crypto = require('node:crypto');
const config = require('./config');
const sessions = require('./session');

/** En-têtes de sécurité (équivalent de helmet, écrit explicitement pour pouvoir le justifier). */
function securityHeaders(req, res, next) {
  res.setHeader('Content-Security-Policy', [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    // 'self' + les équivalents wss:// explicites (certains navigateurs n'associent pas 'self' à wss://)
    "connect-src 'self' " + [...config.ALLOWED_ORIGINS].map((o) => o.replace(/^https:/, 'wss:')).join(' '),
    "manifest-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    'upgrade-insecure-requests',
  ].join('; '));
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  next();
}

function noStore(req, res, next) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  next();
}

const isMutation = (req) => !['GET', 'HEAD', 'OPTIONS'].includes(req.method);

/** Rejette toute requête modifiante dont l'origine n'est pas l'application elle-même. */
function checkOrigin(req, res, next) {
  if (!isMutation(req)) return next();
  const origin = req.headers.origin;
  if (!origin || !config.ALLOWED_ORIGINS.has(origin)) {
    return res.status(403).json({ error: 'Origine refusée' });
  }
  next();
}

/** Les requêtes modifiantes doivent être en JSON (empêche les formulaires HTML cross-site « simples »). */
function requireJsonForMutations(req, res, next) {
  if (isMutation(req) && !req.is('application/json')) {
    return res.status(415).json({ error: 'Content-Type application/json requis' });
  }
  next();
}

/** Limiteur de débit en mémoire (fenêtre fixe). */
function rateLimit({ windowMs, max, key = (req) => req.socket.remoteAddress, message = 'Trop de requêtes, réessayez plus tard' }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
  }, windowMs).unref();
  return (req, res, next) => {
    const k = key(req);
    const now = Date.now();
    let h = hits.get(k);
    if (!h || h.reset <= now) { h = { count: 0, reset: now + windowMs }; hits.set(k, h); }
    h.count++;
    if (h.count > max) {
      res.setHeader('Retry-After', Math.ceil((h.reset - now) / 1000));
      return res.status(429).json({ error: message });
    }
    next();
  };
}

/** Authentification : la requête doit porter un cookie de session valide. */
function requireAuth(req, res, next) {
  const token = sessions.tokenFromRequest(req);
  const s = token && sessions.getSessionFromToken(token);
  if (!s) {
    if (token) sessions.clearSessionCookie(res);
    return res.status(401).json({ error: 'Non authentifié' });
  }
  req.session = s;
  req.user = { id: s.user_id, username: s.username, role: s.role };
  next();
}

/** Protection CSRF (jeton synchronisé, lié à la session, envoyé dans l'en-tête X-CSRF-Token). */
function requireCsrf(req, res, next) {
  if (!isMutation(req)) return next();
  const sent = Buffer.from(String(req.headers['x-csrf-token'] || ''));
  const expected = Buffer.from(req.session.csrf_token);
  if (sent.length !== expected.length || !crypto.timingSafeEqual(sent, expected)) {
    return res.status(403).json({ error: 'Jeton CSRF invalide' });
  }
  next();
}

/** Autorisation basée sur les rôles (RBAC). */
function requireRole(role) {
  return (req, res, next) => (req.user && req.user.role === role ? next() : res.status(403).json({ error: 'Accès refusé' }));
}

module.exports = { securityHeaders, noStore, checkOrigin, requireJsonForMutations, rateLimit, requireAuth, requireCsrf, requireRole };
