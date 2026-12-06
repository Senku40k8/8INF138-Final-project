/**
 * Protocole cryptographique de la messagerie (côté navigateur, Web Crypto API).
 * Aucune primitive n'est implémentée à la main : tout passe par crypto.subtle.
 *
 *  Comptes      PBKDF2-SHA256 (600 000 it.) -> HKDF-SHA256 -> authSecret (serveur) + wrapKey (local)
 *  Identité     ECDSA P-256 (signature)  +  ECDH P-256 (échange de clés), clé ECDH signée par la clé ECDSA
 *  Message      clé de message aléatoire Km (AES-256-GCM), en-tête authentifié en AAD
 *  Distribution Km chiffrée pour chaque participant : ECDH éphémère-statique -> HKDF -> AES-256-GCM (schéma ECIES)
 *  Signature    ECDSA P-256/SHA-256 du contenu + métadonnées (expéditeur, destinataire, id, horodatage)
 */
import { utf8, fromUtf8, b64, unb64, hex, concat } from './encoding.js';

const subtle = crypto.subtle;
export const KDF_ITERATIONS = 600000;
const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' };
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
const SIG = { name: 'ECDSA', hash: 'SHA-256' };
const AES = { name: 'AES-GCM', length: 256 };

export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

/* ======================================================================
 * 1. Dérivation des clés à partir du mot de passe
 * ==================================================================== */
export async function derivePasswordKeys(password, saltB64, iterations) {
  if (!Number.isInteger(iterations) || iterations < KDF_ITERATIONS) {
    // Protection contre un serveur malveillant qui tenterait d'affaiblir la dérivation.
    throw new Error('Paramètres de dérivation refusés');
  }
  const pwKey = await subtle.importKey('raw', utf8.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const master = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations }, pwKey, 256);
  const hk = await subtle.importKey('raw', master, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const empty = new Uint8Array(0);
  const authBits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: empty, info: utf8.encode('securechat/auth/v1') }, hk, 256);
  const wrapKey = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: empty, info: utf8.encode('securechat/keywrap/v1') }, hk, AES, false, ['encrypt', 'decrypt']);
  return { authSecret: hex(authBits), wrapKey };
}

/* ======================================================================
 * 2. Identité de l'utilisateur et trousseau chiffré
 * ==================================================================== */
const dhSigMessage = (username, dhPubB64) => utf8.encode(`securechat/dhkey/v1|${username}|${dhPubB64}`);
const bundleAad = (username) => utf8.encode(`securechat/keybundle/v1|${username}`);

/** Chiffre les clés privées (PKCS#8) avec wrapKey. Le serveur ne stocke que ce blob opaque. */
export async function sealKeyBundle(username, wrapKey, raw) {
  const iv = randomBytes(12);
  const data = utf8.encode(JSON.stringify({ v: 1, sign: b64(raw.sign), dh: b64(raw.dh) }));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: bundleAad(username) }, wrapKey, data);
  data.fill(0);
  return { iv: b64(iv), ct: b64(ct) };
}

/** Déchiffre le trousseau ; échoue (tag GCM invalide) si le mot de passe est faux ou le blob altéré. */
export async function openKeyBundle(username, wrapKey, bundle) {
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(bundle.iv), additionalData: bundleAad(username) }, wrapKey, unb64(bundle.ct));
  const o = JSON.parse(fromUtf8.decode(pt));
  return { sign: unb64(o.sign), dh: unb64(o.dh) };
}

/** Importe les clés privées en mode NON extractible et recalcule les clés publiques correspondantes. */
export async function importIdentity(raw) {
  const signPriv = await subtle.importKey('pkcs8', raw.sign, ECDSA, false, ['sign']);
  const dhPriv = await subtle.importKey('pkcs8', raw.dh, ECDH, false, ['deriveBits']);
  // Clés publiques dérivées localement depuis les clés privées (on ne fait pas confiance au serveur pour les nôtres).
  const pubFrom = async (pkcs8, alg, usages) => {
    const { kty, crv, x, y } = await subtle.exportKey('jwk', await subtle.importKey('pkcs8', pkcs8, alg, true, alg.name === 'ECDSA' ? ['sign'] : ['deriveBits']));
    const pub = await subtle.importKey('jwk', { kty, crv, x, y, ext: true }, alg, true, usages);
    return { key: pub, b64: b64(await subtle.exportKey('spki', pub)) };
  };
  const sp = await pubFrom(raw.sign, ECDSA, ['verify']);
  const dp = await pubFrom(raw.dh, ECDH, []);
  return { signPriv, dhPriv, signPub: sp.key, dhPub: dp.key, signPubB64: sp.b64, dhPubB64: dp.b64 };
}

/** Création d'une nouvelle identité lors de l'inscription. */
export async function generateIdentity(username, wrapKey) {
  const sign = await subtle.generateKey(ECDSA, true, ['sign', 'verify']);
  const dh = await subtle.generateKey(ECDH, true, ['deriveBits']);
  const raw = {
    sign: new Uint8Array(await subtle.exportKey('pkcs8', sign.privateKey)),
    dh: new Uint8Array(await subtle.exportKey('pkcs8', dh.privateKey)),
  };
  const signPub = b64(await subtle.exportKey('spki', sign.publicKey));
  const dhPub = b64(await subtle.exportKey('spki', dh.publicKey));
  const dhPubSig = b64(await subtle.sign(SIG, sign.privateKey, dhSigMessage(username, dhPub)));
  const keyBundle = await sealKeyBundle(username, wrapKey, raw);
  const identity = await importIdentity(raw);
  raw.sign.fill(0); raw.dh.fill(0);
  return { signPub, dhPub, dhPubSig, keyBundle, identity };
}

/* ======================================================================
 * 3. Clés publiques des correspondants et empreintes
 * ==================================================================== */
export async function fingerprintOf(signPubB64, dhPubB64) {
  const h = await subtle.digest('SHA-256', concat(utf8.encode('securechat/fp/v1'), unb64(signPubB64), unb64(dhPubB64)));
  return hex(h).toUpperCase().match(/.{4}/g).join(' ');
}

/** Importe et vérifie les clés publiques d'un utilisateur (la clé ECDH doit être signée par sa clé ECDSA). */
export async function importPeerKeys(username, k) {
  const signKey = await subtle.importKey('spki', unb64(k.signPub), ECDSA, true, ['verify']);
  const ok = await subtle.verify(SIG, signKey, unb64(k.dhPubSig), dhSigMessage(username, k.dhPub));
  if (!ok) throw new Error(`La clé ECDH de ${username} n'est pas signée par sa clé d'identité`);
  const dhKey = await subtle.importKey('spki', unb64(k.dhPub), ECDH, true, []);
  return {
    username, signKey, dhKey, dhPubRaw: unb64(k.dhPub),
    signPubB64: k.signPub, dhPubB64: k.dhPub, fingerprint: await fingerprintOf(k.signPub, k.dhPub),
  };
}

/** Représente sa propre identité comme un « correspondant » (pour chiffrer une copie à soi-même). */
export async function selfPeer(username, identity) {
  return {
    username, signKey: identity.signPub, dhKey: identity.dhPub, dhPubRaw: unb64(identity.dhPubB64),
    signPubB64: identity.signPubB64, dhPubB64: identity.dhPubB64, fingerprint: await fingerprintOf(identity.signPubB64, identity.dhPubB64),
  };
}

/* ======================================================================
 * 4. Chiffrement / déchiffrement des messages
 * ==================================================================== */
// Sérialisation canonique de l'en-tête (ordre des champs fixé) utilisée comme données associées (AAD).
const canonHeader = (h) => JSON.stringify({ v: h.v, id: h.id, from: h.from, to: h.to, ts: h.ts });
const SIG_CONTEXT = 'securechat/msg/v1\n';
const wrapAad = (id, recipient) => utf8.encode(`securechat/keywrap/v1|${id}|${recipient}`);

async function deriveKek(sharedBits, epkRaw, recipientDhSpki, id, recipient) {
  const hk = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const salt = await subtle.digest('SHA-256', concat(epkRaw, recipientDhSpki));
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8.encode(`securechat/msgkey/v1|${id}|${recipient}`) },
    hk, AES, false, ['encrypt', 'decrypt']);
}

/** Chiffre Km pour un destinataire : paire ECDH éphémère (une par message et par destinataire). */
async function wrapMessageKey(recipient, id, kmRaw) {
  const eph = await subtle.generateKey(ECDH, true, ['deriveBits']);
  const epkRaw = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const shared = await subtle.deriveBits({ name: 'ECDH', public: recipient.dhKey }, eph.privateKey, 256);
  const kek = await deriveKek(shared, epkRaw, recipient.dhPubRaw, id, recipient.username);
  const iv = randomBytes(12);
  const wk = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: wrapAad(id, recipient.username) }, kek, kmRaw);
  return { epk: b64(epkRaw), iv: b64(iv), wk: b64(wk) };
}

export async function encryptMessage(identity, me, peer, self, body) {
  const header = { v: 1, id: crypto.randomUUID(), from: me, to: peer.username, ts: Date.now() };
  // Signature du contenu ET des métadonnées : non-répudiation, et impossible de « re-router » le message
  // vers un autre destinataire ou de le rejouer avec un autre identifiant/horodatage.
  const payload = JSON.stringify({ v: 1, id: header.id, from: me, to: peer.username, ts: header.ts, body });
  const sig = b64(await subtle.sign(SIG, identity.signPriv, utf8.encode(SIG_CONTEXT + payload)));
  const plaintext = utf8.encode(JSON.stringify({ payload, sig }));

  const km = await subtle.generateKey(AES, true, ['encrypt']);
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8.encode(canonHeader(header)) }, km, plaintext);
  plaintext.fill(0);

  const kmRaw = new Uint8Array(await subtle.exportKey('raw', km));
  const keys = {};
  keys[peer.username] = await wrapMessageKey(peer, header.id, kmRaw);
  keys[me] = await wrapMessageKey(self, header.id, kmRaw); // copie pour l'historique de l'émetteur
  kmRaw.fill(0);

  return {
    envelope: { header, iv: b64(iv), ct: b64(ct), keys },
    message: { ...header, body, proof: { payload, sig, signPub: self.signPubB64 } },
  };
}

/**
 * Déchiffre et vérifie une enveloppe. Lève une exception si :
 *  - le message n'est pas destiné à cet utilisateur,
 *  - un tag AES-GCM est invalide (altération du chiffré, de l'en-tête ou de la clé enveloppée),
 *  - la signature ECDSA ne correspond pas à la clé publique de l'expéditeur annoncé,
 *  - le contenu signé ne correspond pas à l'en-tête.
 */
export async function decryptMessage(identity, me, env, sender) {
  const h = env.header;
  if (!h || h.v !== 1 || (h.from !== me && h.to !== me)) throw new Error('Enveloppe non destinée à cet utilisateur');
  if (sender.username !== h.from) throw new Error('Expéditeur inattendu');
  const k = env.keys && env.keys[me];
  if (!k) throw new Error('Aucune clé pour cet utilisateur');

  const epkRaw = unb64(k.epk);
  const epk = await subtle.importKey('raw', epkRaw, ECDH, false, []);
  const shared = await subtle.deriveBits({ name: 'ECDH', public: epk }, identity.dhPriv, 256);
  const kek = await deriveKek(shared, epkRaw, unb64(identity.dhPubB64), h.id, me);
  const kmRaw = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(k.iv), additionalData: wrapAad(h.id, me) }, kek, unb64(k.wk));
  const km = await subtle.importKey('raw', kmRaw, 'AES-GCM', false, ['decrypt']);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(env.iv), additionalData: utf8.encode(canonHeader(h)) }, km, unb64(env.ct));

  const { payload, sig } = JSON.parse(fromUtf8.decode(pt));
  const ok = await subtle.verify(SIG, sender.signKey, unb64(sig), utf8.encode(SIG_CONTEXT + payload));
  if (!ok) throw new Error('Signature invalide');
  const p = JSON.parse(payload);
  if (p.v !== 1 || p.id !== h.id || p.from !== h.from || p.to !== h.to || p.ts !== h.ts || typeof p.body !== 'string') {
    throw new Error('Contenu signé incohérent avec l\'en-tête');
  }
  return { id: p.id, from: p.from, to: p.to, ts: p.ts, body: p.body, proof: { payload, sig, signPub: sender.signPubB64 } };
}

/* ======================================================================
 * 5. Non-répudiation : vérification d'une preuve exportée par un tiers
 * ==================================================================== */
export async function verifyProof(proof) {
  if (!proof || typeof proof.payload !== 'string' || typeof proof.sig !== 'string' || typeof proof.signPub !== 'string') {
    throw new Error('Format de preuve invalide');
  }
  const key = await subtle.importKey('spki', unb64(proof.signPub), ECDSA, false, ['verify']);
  const ok = await subtle.verify(SIG, key, unb64(proof.sig), utf8.encode(SIG_CONTEXT + proof.payload));
  return { valid: ok, payload: JSON.parse(proof.payload) };
}
