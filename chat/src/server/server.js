'use strict';
/**
 * Point d'entrée : serveur HTTPS (API REST + fichiers statiques du client) et WSS.
 */
const https = require('node:https');
const express = require('express');
const config = require('./config');
require('./db');
const { loadOrCreateTls } = require('./tls');
const security = require('./security');
const sessions = require('./session');
const { attachWebSocket } = require('./ws');

async function main() {
  const app = express();
  app.disable('x-powered-by');
  app.set('etag', false);

  app.use(security.securityHeaders);

  // API
  app.use('/api',
    security.noStore,
    security.checkOrigin,
    security.requireJsonForMutations,
    express.json({ limit: '64kb', strict: true }));
  app.use('/api', require('./routes/auth'));
  app.use('/api/admin', require('./routes/admin'));
  app.use('/api', require('./routes/api'));
  app.use('/api', (req, res) => res.status(404).json({ error: 'Ressource introuvable' }));

  // Client (frontend)
  app.use(express.static(config.CLIENT_DIR, { dotfiles: 'deny', index: 'index.html' }));
  app.use((req, res) => res.status(404).type('text/plain').send('404'));

  // Gestion des erreurs : aucun détail interne n'est renvoyé au client.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'JSON invalide' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Requête trop volumineuse' });
    console.error('[http] erreur', err);
    res.status(500).json({ error: 'Erreur interne' });
  });

  const tls = await loadOrCreateTls();
  const server = https.createServer({ ...tls, minVersion: 'TLSv1.2' }, app);
  server.headersTimeout = 20000;
  server.requestTimeout = 30000;
  attachWebSocket(server);

  setInterval(sessions.purgeExpired, 10 * 60 * 1000).unref();

  server.listen(config.PORT, config.HOST, () => {
    console.log(`\n  Messagerie sécurisée disponible sur : https://localhost:${config.PORT}\n`);
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
