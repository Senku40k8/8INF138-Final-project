'use strict';
/**
 * Administration (RBAC) : réservée au rôle « admin ».
 * Grâce au chiffrement de bout en bout, un administrateur peut gérer les comptes
 * mais ne peut PAS lire le contenu des messages.
 */
const express = require('express');
const { db } = require('../db');
const sessions = require('../session');
const v = require('../validation');
const { requireAuth, requireCsrf, requireRole } = require('../security');

const router = express.Router();
router.use(requireAuth, requireRole('admin'), requireCsrf);

const stmt = {
  list: db.prepare('SELECT username, role, disabled, locked_until, created_at FROM users ORDER BY username'),
  byName: db.prepare('SELECT id, username FROM users WHERE username = ?'),
  setDisabled: db.prepare('UPDATE users SET disabled = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?'),
};

router.get('/users', (req, res) => {
  const now = Date.now();
  res.json({
    users: stmt.list.all().map((u) => ({
      username: u.username, role: u.role, disabled: !!u.disabled, locked: u.locked_until > now, createdAt: u.created_at,
    })),
  });
});

function setDisabled(disabled) {
  return (req, res) => {
    const username = v.normUsername(req.params.username);
    const u = v.isUsername(username) && stmt.byName.get(username);
    if (!u) return res.status(404).json({ error: 'Utilisateur introuvable' });
    if (u.id === req.user.id) return res.status(400).json({ error: 'Impossible de modifier son propre compte' });
    stmt.setDisabled.run(disabled ? 1 : 0, u.id);
    if (disabled) sessions.destroyUserSessions(u.id); // déconnexion immédiate (HTTP + WebSocket)
    console.log(`[admin] ${req.user.username} a ${disabled ? 'désactivé' : 'réactivé'} ${u.username}`);
    res.json({ ok: true });
  };
}

router.post('/users/:username/disable', setDisabled(true));
router.post('/users/:username/enable', setDisabled(false));

module.exports = router;
