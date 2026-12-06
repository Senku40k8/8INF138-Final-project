'use strict';
/**
 * Configuration centrale du serveur.
 * Toutes les valeurs peuvent être surchargées par des variables d'environnement.
 */
const path = require('node:path');

const PORT = parseInt(process.env.PORT || '3443', 10);

const config = {
  PORT,
  HOST: process.env.HOST || 'localhost',
  DATA_DIR: process.env.DATA_DIR || path.join(__dirname, 'data'),
  CLIENT_DIR: path.join(__dirname, '..', 'client'),

  // Origines autorisées (vérification de l'en-tête Origin : anti-CSRF et anti-CSWSH).
  ALLOWED_ORIGINS: new Set(
    (process.env.ALLOWED_ORIGINS ||
      `https://localhost:${PORT},https://127.0.0.1:${PORT}`)
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean)
  ),

  // Sessions
  SESSION_COOKIE: '__Host-sid', // préfixe __Host- : Secure + Path=/ + pas de Domain imposés par le navigateur
  SESSION_IDLE_MS: 30 * 60 * 1000, // expiration après 30 min d'inactivité
  SESSION_ABSOLUTE_MS: 8 * 60 * 60 * 1000, // durée de vie maximale : 8 h

  // Protection contre la force brute
  MAX_FAILED_LOGINS: 5,
  LOCKOUT_MS: 15 * 60 * 1000,

  // Hachage Argon2id (au-delà des recommandations minimales OWASP)
  ARGON2: { type: 2 /* argon2id */, memoryCost: 64 * 1024, timeCost: 3, parallelism: 1 },

  // Paramètres imposés pour la dérivation de clé côté client (PBKDF2-SHA256)
  KDF_ITERATIONS: 600000,

  // Messagerie
  MAX_WS_PAYLOAD: 64 * 1024,
  MAX_CIPHERTEXT_B64: 48 * 1024,
  MESSAGE_CLOCK_SKEW_MS: 5 * 60 * 1000,
  WS_RATE: { windowMs: 10 * 1000, max: 30 },
};

module.exports = config;
