'use strict';
/**
 * Serveur WebSocket (relais de messages chiffrés de bout en bout).
 *
 * Sécurité :
 *  - connexion uniquement en WSS (TLS) sur /ws ;
 *  - vérification de l'en-tête Origin au handshake (anti Cross-Site WebSocket Hijacking) ;
 *  - authentification par le cookie de session (HttpOnly) au handshake, puis revalidation à chaque message ;
 *  - fermeture immédiate des sockets d'une session révoquée (déconnexion, admin, changement de mot de passe) ;
 *  - l'émetteur déclaré doit être l'utilisateur authentifié (pas d'usurpation) ;
 *  - validation stricte de l'enveloppe, taille maximale, limitation de débit ;
 *  - identifiant de message unique (clé primaire) + fenêtre temporelle => anti-rejeu.
 * Le serveur ne possède aucune clé permettant de déchiffrer les messages.
 */
const { WebSocketServer } = require('ws');
const config = require('./config');
const sessions = require('./session');
const { db } = require('./db');
const v = require('./validation');

const stmt = {
  userByName: db.prepare('SELECT id, username FROM users WHERE username = ? AND disabled = 0'),
  insert: db.prepare('INSERT INTO messages (id, sender_id, recipient_id, ts, envelope, created_at) VALUES (?, ?, ?, ?, ?, ?)'),
};

const socketsByUser = new Map(); // userId -> Set<ws>
const socketsBySession = new Map(); // id_hash -> Set<ws>

function addTo(map, key, ws) {
  if (!map.has(key)) map.set(key, new Set());
  map.get(key).add(ws);
}
function removeFrom(map, key, ws) {
  const set = map.get(key);
  if (!set) return;
  set.delete(ws);
  if (set.size === 0) map.delete(key);
}

function send(ws, obj) {
  if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj));
}

/** Valide une enveloppe et en reconstruit une copie ne contenant que les champs attendus. */
function sanitizeEnvelope(env, senderName) {
  if (!env || typeof env !== 'object') return null;
  const h = env.header;
  if (!h || typeof h !== 'object') return null;
  if (h.v !== 1 || !v.isUuid(h.id) || h.from !== senderName || !v.isUsername(h.to) || h.to === h.from) return null;
  if (!Number.isSafeInteger(h.ts)) return null;
  if (!v.isB64(env.iv, { exact: 12 }) || !v.isB64(env.ct, { min: 17, max: config.MAX_CIPHERTEXT_B64 })) return null;
  if (!env.keys || typeof env.keys !== 'object') return null;
  const names = Object.keys(env.keys);
  if (names.length !== 2 || !names.includes(h.from) || !names.includes(h.to)) return null;
  const keys = {};
  for (const n of [h.from, h.to]) {
    const k = env.keys[n];
    if (!k || !v.isB64(k.epk, { exact: 65 }) || !v.isB64(k.iv, { exact: 12 }) || !v.isB64(k.wk, { exact: 48 })) return null;
    keys[n] = { epk: k.epk, iv: k.iv, wk: k.wk };
  }
  return { header: { v: 1, id: h.id, from: h.from, to: h.to, ts: h.ts }, iv: env.iv, ct: env.ct, keys };
}

function attachWebSocket(server) {
  const wss = new WebSocketServer({ noServer: true, maxPayload: config.MAX_WS_PAYLOAD, perMessageDeflate: false });

  server.on('upgrade', (req, socket, head) => {
    const reject = (code, msg) => {
      socket.write(`HTTP/1.1 ${code} ${msg}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
      socket.destroy();
    };
    if (new URL(req.url, 'https://x').pathname !== '/ws') return reject(404, 'Not Found');
    if (!config.ALLOWED_ORIGINS.has(req.headers.origin)) return reject(403, 'Forbidden');
    const token = sessions.tokenFromRequest(req);
    const s = token && sessions.getSessionFromToken(token);
    if (!s) return reject(401, 'Unauthorized');

    wss.handleUpgrade(req, socket, head, (ws) => {
      ws.user = { id: s.user_id, username: s.username };
      ws.sid = s.id_hash;
      ws.isAlive = true;
      ws.rate = { count: 0, reset: Date.now() + config.WS_RATE.windowMs };
      wss.emit('connection', ws);
    });
  });

  wss.on('connection', (ws) => {
    addTo(socketsByUser, ws.user.id, ws);
    addTo(socketsBySession, ws.sid, ws);
    send(ws, { type: 'hello', username: ws.user.username });

    ws.on('pong', () => { ws.isAlive = true; });
    ws.on('close', () => {
      removeFrom(socketsByUser, ws.user.id, ws);
      removeFrom(socketsBySession, ws.sid, ws);
    });
    ws.on('error', () => ws.terminate());

    ws.on('message', (data, isBinary) => {
      // La session doit toujours être valide (expiration, révocation, compte désactivé…)
      if (!sessions.getSessionByHash(ws.sid)) return ws.close(4001, 'Session expirée');

      const now = Date.now();
      if (ws.rate.reset <= now) ws.rate = { count: 0, reset: now + config.WS_RATE.windowMs };
      if (++ws.rate.count > config.WS_RATE.max) return send(ws, { type: 'error', error: 'Débit trop élevé, ralentissez' });

      if (isBinary) return send(ws, { type: 'error', error: 'Format invalide' });
      let msg;
      try { msg = JSON.parse(data.toString('utf8')); } catch { return send(ws, { type: 'error', error: 'JSON invalide' }); }
      if (!msg || msg.type !== 'send') return send(ws, { type: 'error', error: 'Type de message inconnu' });

      const env = sanitizeEnvelope(msg.envelope, ws.user.username);
      const refId = msg.envelope && msg.envelope.header && v.isUuid(msg.envelope.header.id) ? msg.envelope.header.id : undefined;
      if (!env) return send(ws, { type: 'error', id: refId, error: 'Enveloppe invalide' });
      if (Math.abs(now - env.header.ts) > config.MESSAGE_CLOCK_SKEW_MS) return send(ws, { type: 'error', id: refId, error: 'Horodatage hors fenêtre (horloge désynchronisée ?)' });

      const recipient = stmt.userByName.get(env.header.to);
      if (!recipient) return send(ws, { type: 'error', id: refId, error: 'Destinataire inconnu' });

      try {
        stmt.insert.run(env.header.id, ws.user.id, recipient.id, env.header.ts, JSON.stringify(env), now);
      } catch (e) {
        if (String(e.message).includes('UNIQUE') || String(e.message).includes('PRIMARY')) {
          return send(ws, { type: 'error', id: refId, error: 'Message rejoué (identifiant déjà utilisé)' });
        }
        console.error('[ws] erreur d\'insertion', e.message);
        return send(ws, { type: 'error', id: refId, error: 'Erreur serveur' });
      }

      send(ws, { type: 'ack', id: env.header.id });
      // Livraison au destinataire (tous ses onglets) et aux autres onglets de l'émetteur.
      for (const peer of socketsByUser.get(recipient.id) || []) send(peer, { type: 'message', envelope: env });
      for (const own of socketsByUser.get(ws.user.id) || []) if (own !== ws) send(own, { type: 'message', envelope: env });
    });
  });

  // Fermeture des sockets d'une session révoquée.
  sessions.events.on('revoked', (idHash) => {
    for (const ws of socketsBySession.get(idHash) || []) ws.close(4001, 'Session révoquée');
  });

  // Détection des connexions mortes.
  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (!ws.isAlive) { ws.terminate(); continue; }
      ws.isAlive = false;
      ws.ping();
    }
  }, 30000);
  heartbeat.unref();

  return wss;
}

module.exports = { attachWebSocket };
