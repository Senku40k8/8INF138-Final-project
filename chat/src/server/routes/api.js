'use strict';
/**
 * API de messagerie (lecture). Toutes les routes exigent une session valide.
 * Contrôle d'accès : un utilisateur ne peut lire que les messages dont il est l'émetteur ou le destinataire.
 */
const express = require('express');
const { db } = require('../db');
const v = require('../validation');
const { requireAuth, requireCsrf } = require('../security');

const router = express.Router();
router.use(requireAuth, requireCsrf);

const stmt = {
  search: db.prepare(`SELECT username FROM users WHERE username LIKE ? ESCAPE '\\' AND id <> ? AND disabled = 0 ORDER BY username LIMIT 20`),
  keys: db.prepare('SELECT username, sign_pub, dh_pub, dh_pub_sig FROM users WHERE username = ? AND disabled = 0'),
  userId: db.prepare('SELECT id FROM users WHERE username = ?'),
  conversations: db.prepare(`
    SELECT u.username AS username, MAX(m.ts) AS lastTs
    FROM messages m
    JOIN users u ON u.id = CASE WHEN m.sender_id = ? THEN m.recipient_id ELSE m.sender_id END
    WHERE m.sender_id = ? OR m.recipient_id = ?
    GROUP BY u.id ORDER BY lastTs DESC LIMIT 200`),
  history: db.prepare(`
    SELECT envelope FROM messages
    WHERE ((sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)) AND ts < ?
    ORDER BY ts DESC LIMIT ?`),
};

router.get('/users', (req, res) => {
  const q = v.normUsername(req.query.q);
  if (q.length < 1 || q.length > 32 || !/^[a-z0-9_.-]+$/.test(q)) return res.json({ users: [] });
  const like = q.replace(/[\\%_]/g, (c) => '\\' + c) + '%';
  res.json({ users: stmt.search.all(like, req.user.id).map((r) => r.username) });
});

router.get('/users/:username/keys', (req, res) => {
  const username = v.normUsername(req.params.username);
  const row = v.isUsername(username) && stmt.keys.get(username);
  if (!row) return res.status(404).json({ error: 'Utilisateur introuvable' });
  res.json({ username: row.username, signPub: row.sign_pub, dhPub: row.dh_pub, dhPubSig: row.dh_pub_sig });
});

router.get('/conversations', (req, res) => {
  const id = req.user.id;
  res.json({ conversations: stmt.conversations.all(id, id, id) });
});

router.get('/messages/:username', (req, res) => {
  const peer = v.normUsername(req.params.username);
  const row = v.isUsername(peer) && stmt.userId.get(peer);
  if (!row) return res.status(404).json({ error: 'Utilisateur introuvable' });
  const before = Number.isSafeInteger(Number(req.query.before)) && Number(req.query.before) > 0 ? Number(req.query.before) : Number.MAX_SAFE_INTEGER;
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 100);
  const me = req.user.id;
  const rows = stmt.history.all(me, row.id, row.id, me, before, limit);
  res.json({ messages: rows.map((r) => JSON.parse(r.envelope)).reverse() });
});

module.exports = router;
