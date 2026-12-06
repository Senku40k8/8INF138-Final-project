'use strict';
/**
 * Chargement (ou génération au premier démarrage) du certificat TLS.
 * TLS est une couche de défense supplémentaire : la confidentialité des messages
 * repose avant tout sur le chiffrement de bout en bout réalisé dans le navigateur.
 */
const fs = require('node:fs');
const path = require('node:path');
const selfsigned = require('selfsigned');
const config = require('./config');

async function loadOrCreateTls() {
  const dir = path.join(config.DATA_DIR, 'certs');
  const certPath = process.env.TLS_CERT || path.join(dir, 'cert.pem');
  const keyPath = process.env.TLS_KEY || path.join(dir, 'key.pem');

  if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
    return { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) };
  }

  console.log('[tls] Aucun certificat trouvé : génération d\'un certificat auto-signé (ECDSA P-256)…');
  const notAfter = new Date();
  notAfter.setFullYear(notAfter.getFullYear() + 1);
  const pems = await selfsigned.generate([{ name: 'commonName', value: 'localhost' }], {
    keyType: 'ec',
    curve: 'P-256',
    algorithm: 'sha256',
    notAfterDate: notAfter,
    extensions: [
      { name: 'basicConstraints', cA: false },
      { name: 'keyUsage', digitalSignature: true, keyAgreement: true },
      { name: 'extKeyUsage', serverAuth: true },
      {
        name: 'subjectAltName',
        altNames: [
          { type: 2, value: 'localhost' },
          { type: 7, ip: '127.0.0.1' },
        ],
      },
    ],
  });
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(keyPath, pems.private, { mode: 0o600 });
  fs.writeFileSync(certPath, pems.cert);
  console.log(`[tls] Empreinte du certificat : ${pems.fingerprint}`);
  return { cert: pems.cert, key: pems.private };
}

module.exports = { loadOrCreateTls };
