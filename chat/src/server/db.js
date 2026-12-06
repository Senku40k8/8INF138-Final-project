'use strict';
/**
 * Accès à la base SQLite (module natif node:sqlite, aucune dépendance compilée).
 * Toutes les requêtes utilisent des requêtes préparées (paramètres liés) :
 * aucune concaténation de chaînes => pas d'injection SQL possible.
 */
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const config = require('./config');

fs.mkdirSync(config.DATA_DIR, { recursive: true, mode: 0o700 });
const db = new DatabaseSync(path.join(config.DATA_DIR, 'chat.db'));

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE,
    auth_hash       TEXT    NOT NULL,           -- Argon2id(authSecret)
    kdf_salt        TEXT    NOT NULL,           -- sel PBKDF2 utilisé côté client
    kdf_iterations  INTEGER NOT NULL,
    sign_pub        TEXT    NOT NULL,           -- clé publique ECDSA P-256 (SPKI, base64)
    dh_pub          TEXT    NOT NULL,           -- clé publique ECDH P-256 (SPKI, base64)
    dh_pub_sig      TEXT    NOT NULL,           -- signature de dh_pub par sign_pub
    key_bundle      TEXT    NOT NULL,           -- clés privées chiffrées par le client (opaque pour le serveur)
    role            TEXT    NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    disabled        INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    INTEGER NOT NULL DEFAULT 0,
    created_at      INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id_hash     TEXT    PRIMARY KEY,            -- SHA-256 du jeton (le jeton brut n'est jamais stocké)
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    ip          TEXT,
    user_agent  TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

  CREATE TABLE IF NOT EXISTS messages (
    id            TEXT    PRIMARY KEY,          -- UUID choisi par l'émetteur (unicité => anti-rejeu)
    sender_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ts            INTEGER NOT NULL,
    envelope      TEXT    NOT NULL,             -- enveloppe chiffrée de bout en bout (JSON)
    created_at    INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, ts);
  CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id, ts);
`);

module.exports = { db };
