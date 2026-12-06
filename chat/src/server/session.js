'use strict';
/**
 * Gestion des sessions côté serveur.
 *  - jeton aléatoire de 256 bits (CSPRNG), transmis uniquement dans un cookie HttpOnly/Secure/SameSite=Strict ;
 *  - seul le hachage SHA-256 du jeton est stocké en base (une fuite de la base ne permet pas de voler une session) ;
 *  - nouveau jeton à chaque connexion (anti-fixation de session) ;
 *  - expiration après inactivité ET durée de vie absolue ;
 *  - révocation : déconnexion, changement de mot de passe, désactivation par un admin
 *    (les WebSockets associés sont alors immédiatement fermés via l'événement « revoked »).
 */
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { db } = require('./db');
const config = require('./config');

const events = new EventEmitter();
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

const stmt = {
  insert: db.prepare('INSERT INTO sessions (id_hash, user_id, csrf_token, created_at, last_seen, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)'),
  get: db.prepare(`SELECT s.id_hash, s.user_id, s.csrf_token, s.created_at, s.last_seen,
                          u.username, u.role, u.disabled
                   FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?`),
  touch: db.prepare('UPDATE sessions SET last_seen = ? WHERE id_hash = ?'),
  del: db.prepare('DELETE FROM sessions WHERE id_hash = ?'),
  delUser: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
  delUserExcept: db.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?'),
  listUser: db.prepare('SELECT id_hash FROM sessions WHERE user_id = ?'),
  purge: db.prepare('DELETE FROM sessions WHERE last_seen < ? OR created_at < ?'),
};

function createSession(userId, req) {
  const token = crypto.randomBytes(32).toString('base64url');
  const csrf = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  stmt.insert.run(sha256(token), userId, csrf, now, now, req.socket.remoteAddress || null, String(req.headers['user-agent'] || '').slice(0, 200));
  return { token, csrf };
}

/** Retourne la session valide associée au hachage, ou null (et la supprime si expirée). */
function getSessionByHash(idHash) {
  const s = stmt.get.get(idHash);
  if (!s) return null;
  const now = Date.now();
  if (s.disabled || now - s.last_seen > config.SESSION_IDLE_MS || now - s.created_at > config.SESSION_ABSOLUTE_MS) {
    destroyByHash(idHash);
    return null;
  }
  if (now - s.last_seen > 30 * 1000) stmt.touch.run(now, idHash); // fenêtre glissante (écriture limitée)
  return s;
}

function getSessionFromToken(token) {
  if (typeof token !== 'string' || token.length < 40 || token.length > 64) return null;
  return getSessionByHash(sha256(token));
}

function destroyByHash(idHash) {
  stmt.del.run(idHash);
  events.emit('revoked', idHash);
}

function destroyUserSessions(userId, exceptHash = null) {
  const hashes = stmt.listUser.all(userId).map((r) => r.id_hash).filter((h) => h !== exceptHash);
  if (exceptHash) stmt.delUserExcept.run(userId, exceptHash);
  else stmt.delUser.run(userId);
  hashes.forEach((h) => events.emit('revoked', h));
}

function purgeExpired() {
  const now = Date.now();
  stmt.purge.run(now - config.SESSION_IDLE_MS, now - config.SESSION_ABSOLUTE_MS);
}

/* ---------- Cookies ---------- */
function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function setSessionCookie(res, token) {
  res.append('Set-Cookie', `${config.SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${Math.floor(config.SESSION_ABSOLUTE_MS / 1000)}`);
}

function clearSessionCookie(res) {
  res.append('Set-Cookie', `${config.SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`);
}

function tokenFromRequest(req) {
  return parseCookies(req.headers.cookie)[config.SESSION_COOKIE];
}

module.exports = {
  events, sha256, createSession, getSessionByHash, getSessionFromToken, destroyByHash,
  destroyUserSessions, purgeExpired, setSessionCookie, clearSessionCookie, tokenFromRequest,
};
