'use strict';
/**
 * Secret propre au serveur (généré au premier démarrage, jamais transmis).
 * Sert à calculer des sels PBKDF2 factices mais déterministes pour les comptes
 * inexistants afin d'empêcher l'énumération des utilisateurs via /api/prelogin.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const config = require('./config');

const secretPath = path.join(config.DATA_DIR, 'server.secret');
let secret;
if (fs.existsSync(secretPath)) {
  secret = fs.readFileSync(secretPath);
} else {
  secret = crypto.randomBytes(32);
  fs.writeFileSync(secretPath, secret, { mode: 0o600 });
}

function fakeSaltFor(username) {
  return crypto.createHmac('sha256', secret).update('prelogin-salt|' + username).digest().subarray(0, 16).toString('base64');
}

module.exports = { fakeSaltFor };
