'use strict';
/**
 * Validation stricte des entrées (liste blanche). Tout ce qui ne correspond pas
 * exactement au format attendu est rejeté.
 */
const crypto = require('node:crypto');

const USERNAME_RE = /^[a-z0-9_.-]{3,32}$/;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function normUsername(u) {
  return typeof u === 'string' ? u.trim().toLowerCase() : '';
}
const isUsername = (u) => typeof u === 'string' && USERNAME_RE.test(u);
const isHex64 = (s) => typeof s === 'string' && HEX64_RE.test(s);
const isUuid = (s) => typeof s === 'string' && UUID_RE.test(s);

/** Vérifie qu'une chaîne est du base64 valide et que sa taille décodée est dans les bornes. */
function isB64(s, { min = 1, max = 1 << 20, exact } = {}) {
  if (typeof s !== 'string' || s.length === 0 || s.length > Math.ceil(max / 3) * 4 + 4 || !B64_RE.test(s) || s.length % 4 !== 0) return false;
  const len = Buffer.from(s, 'base64').length;
  if (exact !== undefined) return len === exact;
  return len >= min && len <= max;
}

/** Vérifie qu'une clé publique SPKI est bien une clé EC sur la courbe P-256. */
function parseP256Spki(b64) {
  if (!isB64(b64, { min: 60, max: 200 })) return null;
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails.namedCurve !== 'prime256v1') return null;
    return key;
  } catch {
    return null;
  }
}

/** Vérifie une signature ECDSA P-256 / SHA-256 au format IEEE P1363 (format produit par Web Crypto). */
function verifyEcdsa(publicKey, message, sigB64) {
  if (!isB64(sigB64, { exact: 64 })) return false;
  try {
    return crypto.verify('sha256', Buffer.from(message, 'utf8'), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(sigB64, 'base64'));
  } catch {
    return false;
  }
}

/** Valide un « key bundle » chiffré par le client : { iv, ct } */
function isKeyBundle(kb) {
  return kb && typeof kb === 'object' && isB64(kb.iv, { exact: 12 }) && isB64(kb.ct, { min: 100, max: 4096 }) && Object.keys(kb).length === 2;
}

module.exports = { normUsername, isUsername, isHex64, isUuid, isB64, parseP256Spki, verifyEcdsa, isKeyBundle };
