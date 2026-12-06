'use strict';
/**
 * Inscription, connexion, déconnexion, changement de mot de passe.
 *
 * Modèle « zero-knowledge » : le mot de passe ne quitte JAMAIS le navigateur.
 * Le client dérive  master = PBKDF2-SHA256(mot de passe, sel, 600 000 itérations), puis
 *   authSecret = HKDF(master, "securechat/auth/v1")    -> envoyé au serveur (prouve la connaissance du mot de passe)
 *   wrapKey    = HKDF(master, "securechat/keywrap/v1") -> reste dans le navigateur (chiffre les clés privées)
 * Le serveur ne stocke que Argon2id(authSecret) et ne peut donc ni retrouver le mot de passe,
 * ni déchiffrer les clés privées des utilisateurs.
 */
const express = require('express');
const crypto = require('node:crypto');
const argon2 = require('argon2');
const { db } = require('../db');
const config = require('../config');
const sessions = require('../session');
const { fakeSaltFor } = require('../secrets');
const v = require('../validation');
const { rateLimit, requireAuth, requireCsrf } = require('../security');

const router = express.Router();

const stmt = {
  byName: db.prepare('SELECT * FROM users WHERE username = ?'),
  insert: db.prepare(`INSERT INTO users (username, auth_hash, kdf_salt, kdf_iterations, sign_pub, dh_pub, dh_pub_sig, key_bundle, created_at)
                      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`),
  fail: db.prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?'),
  success: db.prepare('UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?'),
  rehash: db.prepare('UPDATE users SET auth_hash = ? WHERE id = ?'),
  changePwd: db.prepare('UPDATE users SET auth_hash = ?, kdf_salt = ?, key_bundle = ? WHERE id = ?'),
  byId: db.prepare('SELECT * FROM users WHERE id = ?'),
};

// Hachage factice : la vérification d'un compte inexistant prend le même temps (anti-énumération par timing).
const dummyHashPromise = argon2.hash(crypto.randomBytes(32).toString('hex'), config.ARGON2);

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, message: 'Trop de tentatives, réessayez dans quelques minutes' });
const registerLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 10, message: 'Trop d\'inscriptions depuis cette adresse' });

const GENERIC_LOGIN_ERROR = 'Identifiants invalides ou compte temporairement verrouillé';
const dhSigMessage = (username, dhPub) => `securechat/dhkey/v1|${username}|${dhPub}`;

function startSession(req, res, user) {
  // Anti-fixation : toute session existante sur ce navigateur est détruite, un nouveau jeton est émis.
  const old = sessions.tokenFromRequest(req);
  if (old) sessions.destroyByHash(sessions.sha256(old));
  const { token, csrf } = sessions.createSession(user.id, req);
  sessions.setSessionCookie(res, token);
  return csrf;
}

/* ---------- Inscription ---------- */
router.post('/register', registerLimiter, async (req, res) => {
  const b = req.body || {};
  const username = v.normUsername(b.username);
  if (!v.isUsername(username)) return res.status(400).json({ error: 'Nom d\'utilisateur invalide (3 à 32 caractères : a-z, 0-9, . _ -)' });
  if (!v.isHex64(b.authSecret)) return res.status(400).json({ error: 'Données d\'authentification invalides' });
  if (!v.isB64(b.kdfSalt, { exact: 16 }) || b.kdfIterations !== config.KDF_ITERATIONS) return res.status(400).json({ error: 'Paramètres de dérivation invalides' });
  const signKey = v.parseP256Spki(b.signPub);
  if (!signKey || !v.parseP256Spki(b.dhPub)) return res.status(400).json({ error: 'Clés publiques invalides' });
  // La clé d'échange (ECDH) doit être signée par la clé d'identité (ECDSA) : on lie les deux clés.
  if (!v.verifyEcdsa(signKey, dhSigMessage(username, b.dhPub), b.dhPubSig)) return res.status(400).json({ error: 'Signature de la clé ECDH invalide' });
  if (!v.isKeyBundle(b.keyBundle)) return res.status(400).json({ error: 'Trousseau de clés invalide' });

  if (stmt.byName.get(username)) return res.status(409).json({ error: 'Nom d\'utilisateur indisponible' });

  const authHash = await argon2.hash(b.authSecret, config.ARGON2);
  let info;
  try {
    info = stmt.insert.run(username, authHash, b.kdfSalt, b.kdfIterations, b.signPub, b.dhPub, b.dhPubSig, JSON.stringify(b.keyBundle), Date.now());
  } catch (e) {
    if (String(e.message).includes('UNIQUE')) return res.status(409).json({ error: 'Nom d\'utilisateur indisponible' });
    throw e;
  }
  const user = stmt.byId.get(Number(info.lastInsertRowid));
  console.log(`[auth] inscription : ${username}`);
  const csrfToken = startSession(req, res, user);
  res.status(201).json({ username, role: user.role, csrfToken, signPub: user.sign_pub, dhPub: user.dh_pub });
});

/* ---------- Pré-connexion : récupération du sel PBKDF2 ---------- */
router.post('/prelogin', authLimiter, (req, res) => {
  const username = v.normUsername((req.body || {}).username);
  if (!v.isUsername(username)) return res.status(400).json({ error: 'Nom d\'utilisateur invalide' });
  const u = stmt.byName.get(username);
  // Compte inconnu : sel factice déterministe => la réponse est indiscernable d'un vrai compte.
  res.json({ kdfSalt: u ? u.kdf_salt : fakeSaltFor(username), kdfIterations: u ? u.kdf_iterations : config.KDF_ITERATIONS });
});

/* ---------- Connexion ---------- */
router.post('/login', authLimiter, async (req, res) => {
  const b = req.body || {};
  const username = v.normUsername(b.username);
  if (!v.isUsername(username) || !v.isHex64(b.authSecret)) return res.status(400).json({ error: GENERIC_LOGIN_ERROR });

  const u = stmt.byName.get(username);
  if (!u) {
    await argon2.verify(await dummyHashPromise, b.authSecret).catch(() => {});
    return res.status(401).json({ error: GENERIC_LOGIN_ERROR });
  }
  const now = Date.now();
  if (u.disabled || u.locked_until > now) {
    await argon2.verify(await dummyHashPromise, b.authSecret).catch(() => {});
    return res.status(401).json({ error: GENERIC_LOGIN_ERROR });
  }

  const ok = await argon2.verify(u.auth_hash, b.authSecret).catch(() => false);
  if (!ok) {
    const attempts = u.failed_attempts + 1;
    if (attempts >= config.MAX_FAILED_LOGINS) {
      stmt.fail.run(0, now + config.LOCKOUT_MS, u.id);
      console.warn(`[auth] compte verrouillé après ${attempts} échecs : ${username}`);
    } else {
      stmt.fail.run(attempts, 0, u.id);
    }
    return res.status(401).json({ error: GENERIC_LOGIN_ERROR });
  }

  stmt.success.run(u.id);
  if (argon2.needsRehash(u.auth_hash, config.ARGON2)) stmt.rehash.run(await argon2.hash(b.authSecret, config.ARGON2), u.id);

  const csrfToken = startSession(req, res, u);
  console.log(`[auth] connexion : ${username}`);
  res.json({
    username: u.username, role: u.role, csrfToken,
    keyBundle: JSON.parse(u.key_bundle), signPub: u.sign_pub, dhPub: u.dh_pub,
  });
});

/* ---------- Session courante ---------- */
router.get('/me', requireAuth, (req, res) => {
  const u = stmt.byId.get(req.user.id);
  res.json({ username: u.username, role: u.role, csrfToken: req.session.csrf_token, signPub: u.sign_pub, dhPub: u.dh_pub });
});

/** Trousseau chiffré + paramètres KDF (utilisé pour le changement de mot de passe). */
router.get('/me/keybundle', requireAuth, (req, res) => {
  const u = stmt.byId.get(req.user.id);
  res.json({ kdfSalt: u.kdf_salt, kdfIterations: u.kdf_iterations, keyBundle: JSON.parse(u.key_bundle) });
});

/* ---------- Déconnexion ---------- */
router.post('/logout', requireAuth, requireCsrf, (req, res) => {
  sessions.destroyByHash(req.session.id_hash);
  sessions.clearSessionCookie(res);
  res.json({ ok: true });
});

/* ---------- Changement de mot de passe ---------- */
router.post('/change-password', authLimiter, requireAuth, requireCsrf, async (req, res) => {
  const b = req.body || {};
  if (!v.isHex64(b.currentAuthSecret) || !v.isHex64(b.newAuthSecret) || !v.isB64(b.newKdfSalt, { exact: 16 }) || !v.isKeyBundle(b.newKeyBundle)) {
    return res.status(400).json({ error: 'Requête invalide' });
  }
  const u = stmt.byId.get(req.user.id);
  const ok = await argon2.verify(u.auth_hash, b.currentAuthSecret).catch(() => false);
  if (!ok) return res.status(403).json({ error: 'Mot de passe actuel incorrect' });

  stmt.changePwd.run(await argon2.hash(b.newAuthSecret, config.ARGON2), b.newKdfSalt, JSON.stringify(b.newKeyBundle), u.id);
  // Toutes les autres sessions de l'utilisateur sont révoquées.
  sessions.destroyUserSessions(u.id, req.session.id_hash);
  console.log(`[auth] mot de passe modifié : ${u.username}`);
  res.json({ ok: true });
});

module.exports = router;
