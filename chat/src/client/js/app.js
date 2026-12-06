/**
 * Application cliente (interface + logique). Règle d'or anti-XSS : aucune donnée
 * n'est insérée via innerHTML ; tout passe par textContent / createElement.
 */
import { api, setCsrf, ApiError } from './api.js';
import * as C from './crypto.js';
import { b64 } from './encoding.js';
import { saveIdentity, loadIdentity, clearIdentities } from './keystore.js';

const $ = (id) => document.getElementById(id);
const USERNAME_RE = /^[a-z0-9_.-]{3,32}$/;
const MAX_MESSAGE_LEN = 4000;

const state = {
  me: null, role: null, identity: null, self: null,
  ws: null, wsRetry: 0, wsTimer: null,
  peers: new Map(), // username -> { keys, status, pinnedFp }
  current: null, seen: new Set(), pending: new Map(),
  conversations: [], unread: new Set(),
};

/* ====================================================================
 * Utilitaires d'interface
 * ================================================================== */
function el(tag, props = {}, children = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of [].concat(children)) if (c) e.append(c);
  return e;
}

let toastTimer;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 4500);
}

function setStatus(id, msg, kind = '') {
  const s = $(id);
  s.textContent = msg;
  s.className = 'status' + (kind ? ' ' + kind : '');
}

const fmtTime = (ts) => new Date(ts).toLocaleString('fr-CA', { dateStyle: 'short', timeStyle: 'short' });

function showView(name) {
  for (const v of ['auth', 'chat', 'admin']) $('view-' + v).hidden = v !== name;
  $('user-nav').hidden = name === 'auth';
  $('btn-chat').hidden = name !== 'admin';
  $('btn-admin').hidden = !(state.role === 'admin' && name !== 'admin');
}

/* ====================================================================
 * Politique de mot de passe (appliquée côté client : le serveur ne voit jamais le mot de passe)
 * ================================================================== */
const COMMON = new Set(['password', 'motdepasse', '123456789012', 'azertyuiop', 'qwertyuiop', 'administrator',
  'password1234', 'motdepasse123', 'iloveyou1234', 'azerty123456', 'qwerty123456', 'abcdefghijkl', 'sunshine1234',
  'football1234', 'welcome12345', 'letmein12345', 'bienvenue123', 'soleil123456', '000000000000', '111111111111']);

function passwordRules(pwd, username) {
  const lower = pwd.toLowerCase();
  return [
    { ok: pwd.length >= 12, text: 'Au moins 12 caractères' },
    { ok: /[a-z]/.test(pwd) && /[A-Z]/.test(pwd), text: 'Majuscules et minuscules' },
    { ok: /\d/.test(pwd) && /[^A-Za-z0-9]/.test(pwd), text: 'Au moins un chiffre et un symbole' },
    { ok: pwd.length > 0 && !COMMON.has(lower) && !(username && username.length >= 3 && lower.includes(username.toLowerCase())), text: 'Pas un mot de passe courant ni le nom d\'utilisateur' },
  ];
}

function renderRules(list, pwd, username) {
  list.replaceChildren(...passwordRules(pwd, username).map((r) => el('li', { class: r.ok ? 'ok' : '', text: r.text })));
}

const passwordOk = (pwd, username) => passwordRules(pwd, username).every((r) => r.ok);

/* ====================================================================
 * Authentification
 * ================================================================== */
function switchTab(tab) {
  $('tab-login').classList.toggle('active', tab === 'login');
  $('tab-register').classList.toggle('active', tab === 'register');
  $('form-login').hidden = tab !== 'login';
  $('form-register').hidden = tab !== 'register';
  setStatus('auth-status', '');
}

async function onRegister(e) {
  e.preventDefault();
  const f = e.target;
  const username = f.username.value.trim().toLowerCase();
  const password = f.password.value;
  if (!USERNAME_RE.test(username)) return setStatus('auth-status', 'Nom d\'utilisateur invalide.', 'error');
  if (!passwordOk(password, username)) return setStatus('auth-status', 'Le mot de passe ne respecte pas la politique.', 'error');
  if (password !== f.confirm.value) return setStatus('auth-status', 'Les mots de passe ne correspondent pas.', 'error');

  const btn = f.querySelector('button[type=submit]');
  btn.disabled = true;
  try {
    setStatus('auth-status', 'Dérivation de la clé et génération de vos clés…');
    const kdfSalt = b64(C.randomBytes(16));
    const { authSecret, wrapKey } = await C.derivePasswordKeys(password, kdfSalt, C.KDF_ITERATIONS);
    const id = await C.generateIdentity(username, wrapKey);
    const res = await api('POST', '/register', {
      username, authSecret, kdfSalt, kdfIterations: C.KDF_ITERATIONS,
      signPub: id.signPub, dhPub: id.dhPub, dhPubSig: id.dhPubSig, keyBundle: id.keyBundle,
    });
    f.reset();
    await startSession(res, id.identity);
  } catch (err) {
    setStatus('auth-status', err instanceof ApiError ? err.message : 'Échec de l\'inscription.', 'error');
  } finally {
    btn.disabled = false;
  }
}

async function onLogin(e) {
  e.preventDefault();
  const f = e.target;
  const username = f.username.value.trim().toLowerCase();
  const password = f.password.value;
  if (!USERNAME_RE.test(username) || !password) return setStatus('auth-status', 'Identifiants invalides.', 'error');

  const btn = f.querySelector('button[type=submit]');
  btn.disabled = true;
  try {
    setStatus('auth-status', 'Vérification…');
    const pre = await api('POST', '/prelogin', { username });
    const { authSecret, wrapKey } = await C.derivePasswordKeys(password, pre.kdfSalt, pre.kdfIterations);
    const res = await api('POST', '/login', { username, authSecret });
    let identity;
    try {
      const raw = await C.openKeyBundle(res.username, wrapKey, res.keyBundle);
      identity = await C.importIdentity(raw);
      raw.sign.fill(0); raw.dh.fill(0);
    } catch {
      throw new Error('Impossible de déchiffrer vos clés (trousseau altéré ?)');
    }
    f.reset();
    await startSession(res, identity);
  } catch (err) {
    setStatus('auth-status', err.message || 'Échec de la connexion.', 'error');
  } finally {
    btn.disabled = false;
  }
}

async function startSession(res, identity) {
  setCsrf(res.csrfToken);
  state.me = res.username;
  state.role = res.role;
  state.identity = identity;
  state.self = await C.selfPeer(res.username, identity);
  // Les clés publiées par le serveur doivent correspondre à nos clés privées.
  if (res.signPub !== identity.signPubB64 || res.dhPub !== identity.dhPubB64) {
    toast('Alerte : les clés publiques publiées par le serveur ne correspondent pas à vos clés privées !');
  }
  await saveIdentity(res.username, identity);
  enterApp();
}

async function restoreSession() {
  try {
    const me = await api('GET', '/me');
    const identity = await loadIdentity(me.username);
    if (!identity) throw new Error('no-keys');
    await startSession(me, identity);
  } catch {
    await clearLocalState();
    showView('auth');
  }
}

async function logout() {
  try { await api('POST', '/logout', {}); } catch { /* session déjà invalide */ }
  await clearLocalState();
  location.reload();
}

async function clearLocalState() {
  try { await clearIdentities(); } catch { /* ignore */ }
  setCsrf(null);
  if (state.ws) { state.ws.onclose = null; state.ws.close(); }
  clearTimeout(state.wsTimer);
  Object.assign(state, { me: null, role: null, identity: null, self: null, ws: null, current: null });
  state.peers.clear(); state.seen.clear(); state.pending.clear(); state.unread.clear();
}

async function sessionEnded(msg) {
  await clearLocalState();
  showView('auth');
  setStatus('auth-status', msg, 'error');
}

/* ====================================================================
 * Application
 * ================================================================== */
function enterApp() {
  $('me-name').textContent = state.me;
  $('me-role').hidden = state.role !== 'admin';
  showView('chat');
  connectWs();
  loadConversations();
}

/* ---------- WebSocket ---------- */
function connectWs() {
  const ws = new WebSocket(`wss://${location.host}/ws`);
  state.ws = ws;
  ws.onopen = () => {
    state.wsRetry = 0;
    if (state.current) openConversation(state.current, true); // rattrape les messages manqués
  };
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    handleWsMessage(msg);
  };
  ws.onclose = (ev) => {
    state.ws = null;
    if (!state.me) return;
    if (ev.code === 4001) return sessionEnded('Votre session a expiré ou a été révoquée. Veuillez vous reconnecter.');
    // Échec du handshake (session invalide) ou coupure réseau : on vérifie la session puis on se reconnecte.
    const delay = Math.min(1000 * 2 ** state.wsRetry++, 15000);
    state.wsTimer = setTimeout(async () => {
      try { await api('GET', '/me'); connectWs(); } catch (e) {
        if (e instanceof ApiError && e.status === 401) sessionEnded('Votre session a expiré. Veuillez vous reconnecter.');
        else connectWs();
      }
    }, delay);
  };
}

async function handleWsMessage(msg) {
  if (msg.type === 'message' && msg.envelope && msg.envelope.header) {
    const h = msg.envelope.header;
    const peer = h.from === state.me ? h.to : h.from;
    if (peer === state.current) {
      await showEnvelope(msg.envelope, true);
    } else {
      state.unread.add(peer);
      toast(`Nouveau message de ${peer}`);
    }
    bumpConversation(peer, h.ts);
  } else if (msg.type === 'ack') {
    const li = state.pending.get(msg.id);
    if (li) { li.querySelector('.state').textContent = '✓ reçu par le serveur'; state.pending.delete(msg.id); }
  } else if (msg.type === 'error') {
    const li = msg.id && state.pending.get(msg.id);
    if (li) { li.classList.add('failed'); li.querySelector('.state').textContent = '✗ non envoyé'; state.pending.delete(msg.id); }
    toast(msg.error || 'Erreur');
  }
}

/* ---------- Conversations ---------- */
async function loadConversations() {
  try {
    const { conversations } = await api('GET', '/conversations');
    state.conversations = conversations;
    renderConversations();
  } catch (e) { handleApiError(e); }
}

function bumpConversation(peer, ts) {
  state.conversations = [{ username: peer, lastTs: ts }, ...state.conversations.filter((c) => c.username !== peer)];
  renderConversations();
}

function renderConversations() {
  const ul = $('conversations');
  if (state.conversations.length === 0) {
    ul.replaceChildren(el('li', { class: 'hint', text: 'Aucune conversation pour l\'instant.' }));
    return;
  }
  ul.replaceChildren(...state.conversations.map((c) => el('li', {}, [
    el('button', {
      type: 'button',
      class: [c.username === state.current ? 'active' : '', state.unread.has(c.username) ? 'unread' : ''].join(' ').trim(),
      onclick: () => openConversation(c.username),
    }, [el('span', { text: c.username }), el('span', { class: 'meta', text: c.lastTs ? fmtTime(c.lastTs) : '' })]),
  ])));
}

let searchTimer;
function onSearchInput() {
  clearTimeout(searchTimer);
  const q = $('search-input').value.trim().toLowerCase();
  const ul = $('search-results');
  if (!q) { ul.hidden = true; return; }
  searchTimer = setTimeout(async () => {
    try {
      const { users } = await api('GET', '/users?q=' + encodeURIComponent(q));
      ul.hidden = false;
      ul.replaceChildren(...(users.length ? users.map((u) => el('li', {}, [
        el('button', { type: 'button', onclick: () => { $('search-input').value = ''; ul.hidden = true; openConversation(u); } }, [el('span', { text: u }), el('span', { class: 'meta', text: 'Écrire' })]),
      ])) : [el('li', { class: 'hint', text: 'Aucun utilisateur trouvé.' })]));
    } catch (e) { handleApiError(e); }
  }, 250);
}

/* ---------- Clés des correspondants : TOFU + vérification d'empreinte ---------- */
const pinsKey = () => `securechat:pins:${state.me}`;
function loadPins() {
  try { return JSON.parse(localStorage.getItem(pinsKey())) || {}; } catch { return {}; }
}
function savePins(p) { localStorage.setItem(pinsKey(), JSON.stringify(p)); }

async function getPeer(username, refresh = false) {
  if (!refresh && state.peers.has(username)) return state.peers.get(username);
  const k = await api('GET', `/users/${encodeURIComponent(username)}/keys`);
  if (k.username !== username) throw new Error('Réponse incohérente du serveur');
  const keys = await C.importPeerKeys(username, k);
  const pins = loadPins();
  const pin = pins[username];
  let status;
  if (!pin) {
    // Premier contact : on épingle la clé (Trust On First Use).
    pins[username] = { fp: keys.fingerprint, verified: false };
    savePins(pins);
    status = 'unverified';
  } else if (pin.fp === keys.fingerprint) {
    status = pin.verified ? 'verified' : 'unverified';
  } else {
    status = 'changed';
  }
  const peer = { keys, status, pinnedFp: pin ? pin.fp : keys.fingerprint };
  state.peers.set(username, peer);
  return peer;
}

function renderTrust(peer) {
  const t = $('conv-trust');
  const labels = {
    verified: '✔ Identité vérifiée',
    unverified: '● Identité non vérifiée (clé épinglée au premier contact)',
    changed: '⚠ Clé modifiée — envoi bloqué',
  };
  t.textContent = labels[peer.status];
  t.className = 'trust ' + peer.status;
  $('key-warning').hidden = peer.status !== 'changed';
  const blocked = peer.status === 'changed';
  $('msg-input').disabled = blocked;
  $('form-send').querySelector('button').disabled = blocked;
}

/* ---------- Affichage d'une conversation ---------- */
async function openConversation(username, keepScroll = false) {
  state.current = username;
  state.unread.delete(username);
  renderConversations();
  $('conv-empty').hidden = true;
  $('conv').hidden = false;
  $('conv-peer').textContent = username;
  const list = $('messages');
  if (!keepScroll) list.replaceChildren(el('li', { class: 'hint', text: 'Déchiffrement…' }));
  try {
    const peer = await getPeer(username);
    if (state.current !== username) return;
    renderTrust(peer);
    const { messages } = await api('GET', `/messages/${encodeURIComponent(username)}?limit=100`);
    if (state.current !== username) return;
    state.seen.clear();
    state.pending.clear();
    list.replaceChildren();
    for (const env of messages) await showEnvelope(env, false);
    if (messages.length === 0) list.append(el('li', { class: 'hint', text: 'Aucun message. Les messages sont chiffrés de bout en bout.' }));
    list.scrollTop = list.scrollHeight;
    if (!$('msg-input').disabled) $('msg-input').focus();
  } catch (e) {
    list.replaceChildren(el('li', { class: 'hint', text: e.message || 'Erreur' }));
    handleApiError(e);
  }
}

async function showEnvelope(env, live) {
  const h = env.header;
  if (!h || state.seen.has(h.id)) return; // doublon / rejeu : ignoré
  const peerName = h.from === state.me ? h.to : h.from;
  if (peerName !== state.current) return;
  state.seen.add(h.id);
  const list = $('messages');
  const hint = list.querySelector('li.hint');
  if (hint) hint.remove();
  try {
    const sender = h.from === state.me ? state.self : (await getPeer(h.from)).keys;
    const m = await C.decryptMessage(state.identity, state.me, env, sender);
    if (live && Math.abs(Date.now() - m.ts) > 5 * 60 * 1000) throw new Error('Message trop ancien (rejeu possible)');
    list.append(renderMessage(m, h.from === state.me));
  } catch (err) {
    list.append(el('li', { class: 'msg invalid' }, [
      el('p', { class: 'body', text: '⚠ Message rejeté : intégrité ou authenticité non vérifiable.' }),
      el('div', { class: 'info', text: `${fmtTime(h.ts)} · ${err.name === 'OperationError' ? 'déchiffrement impossible (tag AES-GCM invalide : données altérées)' : (err.message || 'erreur')}` }),
    ]));
  }
  list.scrollTop = list.scrollHeight;
}

function renderMessage(m, mine, stateText = '') {
  const info = el('div', { class: 'info' }, [
    el('span', { text: fmtTime(m.ts) }),
    el('span', { text: '🔒 signé', title: 'Chiffré de bout en bout (AES-256-GCM) et signé (ECDSA P-256)' }),
    el('button', { type: 'button', onclick: () => showProof(m.proof), text: 'preuve' }),
  ]);
  if (mine) info.append(el('span', { class: 'state', text: stateText }));
  return el('li', { class: 'msg' + (mine ? ' mine' : ''), 'data-id': m.id }, [el('p', { class: 'body', text: m.body }), info]);
}

/* ---------- Envoi ---------- */
async function onSend(e) {
  e.preventDefault();
  const input = $('msg-input');
  const body = input.value.trim();
  if (!body || !state.current) return;
  if (body.length > MAX_MESSAGE_LEN) return toast(`Message trop long (max ${MAX_MESSAGE_LEN} caractères).`);
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return toast('Connexion au serveur indisponible, réessayez.');
  try {
    const peer = await getPeer(state.current);
    if (peer.status === 'changed') return toast('Envoi bloqué : la clé de ce correspondant a changé.');
    const { envelope, message } = await C.encryptMessage(state.identity, state.me, peer.keys, state.self, body);
    state.seen.add(message.id);
    const list = $('messages');
    const hint = list.querySelector('li.hint');
    if (hint) hint.remove();
    const li = renderMessage(message, true, 'envoi…');
    state.pending.set(message.id, li);
    list.append(li);
    list.scrollTop = list.scrollHeight;
    state.ws.send(JSON.stringify({ type: 'send', envelope }));
    input.value = '';
    bumpConversation(state.current, message.ts);
  } catch (err) {
    toast(err.message || 'Échec du chiffrement');
  }
}

/* ---------- Preuves (non-répudiation) ---------- */
let currentProof = null;
function showProof(proof) {
  currentProof = JSON.stringify(proof, null, 2);
  $('proof-json').textContent = currentProof;
  $('dlg-proof').showModal();
}

async function onVerifyProof(e) {
  e.preventDefault();
  try {
    const { valid, payload } = await C.verifyProof(JSON.parse(e.target.proof.value));
    if (!valid) return setStatus('proof-status', '✗ Signature INVALIDE : contenu modifié ou mauvais auteur.', 'error');
    setStatus('proof-status', `✔ Signature valide : « ${payload.body.slice(0, 80)} » écrit par ${payload.from} pour ${payload.to} le ${fmtTime(payload.ts)}. Vérifiez que la clé publique (signPub) est bien celle de ${payload.from}.`, 'ok');
  } catch (err) {
    setStatus('proof-status', 'Preuve illisible : ' + (err.message || 'format invalide'), 'error');
  }
}

/* ---------- Dialogue sécurité ---------- */
function openSecurity() {
  $('fp-me').textContent = state.self.fingerprint;
  const peer = state.current && state.peers.get(state.current);
  $('fp-peer-section').hidden = !peer;
  if (peer) {
    $('fp-peer-name').textContent = state.current;
    $('fp-peer').textContent = peer.keys.fingerprint;
    $('fp-peer-old').hidden = peer.status !== 'changed';
    $('fp-peer-pinned').textContent = peer.pinnedFp;
    $('btn-verify-peer').hidden = peer.status !== 'unverified';
    $('btn-accept-key').hidden = peer.status !== 'changed';
  }
  setStatus('pwd-status', '');
  setStatus('proof-status', '');
  $('dlg-security').showModal();
}

function trustCurrentPeer(verified) {
  const peer = state.peers.get(state.current);
  if (!peer) return;
  const pins = loadPins();
  pins[state.current] = { fp: peer.keys.fingerprint, verified };
  savePins(pins);
  peer.status = verified ? 'verified' : 'unverified';
  peer.pinnedFp = peer.keys.fingerprint;
  renderTrust(peer);
  $('dlg-security').close();
  openConversation(state.current);
}

async function onChangePassword(e) {
  e.preventDefault();
  const f = e.target;
  if (!passwordOk(f.password.value, state.me)) return setStatus('pwd-status', 'Le nouveau mot de passe ne respecte pas la politique (12+ caractères, majuscules, minuscules, chiffre, symbole).', 'error');
  if (f.password.value !== f.confirm.value) return setStatus('pwd-status', 'Les mots de passe ne correspondent pas.', 'error');
  const btn = f.querySelector('button');
  btn.disabled = true;
  try {
    setStatus('pwd-status', 'Re-chiffrement de vos clés…');
    const data = await api('GET', '/me/keybundle');
    const cur = await C.derivePasswordKeys(f.current.value, data.kdfSalt, data.kdfIterations);
    let raw;
    try { raw = await C.openKeyBundle(state.me, cur.wrapKey, data.keyBundle); } catch { throw new Error('Mot de passe actuel incorrect'); }
    const newKdfSalt = b64(C.randomBytes(16));
    const nw = await C.derivePasswordKeys(f.password.value, newKdfSalt, C.KDF_ITERATIONS);
    const newKeyBundle = await C.sealKeyBundle(state.me, nw.wrapKey, raw);
    raw.sign.fill(0); raw.dh.fill(0);
    await api('POST', '/change-password', { currentAuthSecret: cur.authSecret, newAuthSecret: nw.authSecret, newKdfSalt, newKeyBundle });
    f.reset();
    setStatus('pwd-status', 'Mot de passe modifié. Vos autres sessions ont été déconnectées.', 'ok');
  } catch (err) {
    setStatus('pwd-status', err.message || 'Échec', 'error');
  } finally {
    btn.disabled = false;
  }
}

/* ---------- Administration ---------- */
async function openAdmin() {
  showView('admin');
  try {
    const { users } = await api('GET', '/admin/users');
    $('admin-users').replaceChildren(...users.map((u) => {
      const etat = u.disabled ? 'Désactivé' : u.locked ? 'Verrouillé (échecs)' : 'Actif';
      const action = u.username === state.me ? el('span', { class: 'hint', text: '(vous)' })
        : el('button', {
          type: 'button', class: u.disabled ? '' : 'danger', text: u.disabled ? 'Réactiver' : 'Désactiver',
          onclick: async () => {
            try { await api('POST', `/admin/users/${encodeURIComponent(u.username)}/${u.disabled ? 'enable' : 'disable'}`, {}); openAdmin(); } catch (e) { handleApiError(e); }
          },
        });
      return el('tr', {}, [el('td', { text: u.username }), el('td', { text: u.role }), el('td', { text: etat }), el('td', { text: fmtTime(u.createdAt) }), el('td', {}, [action])]);
    }));
  } catch (e) { handleApiError(e); }
}

function handleApiError(e) {
  if (e instanceof ApiError && e.status === 401) return sessionEnded('Votre session a expiré. Veuillez vous reconnecter.');
  toast(e.message || 'Erreur');
}

/* ====================================================================
 * Initialisation
 * ================================================================== */
function init() {
  if (!window.isSecureContext || !crypto.subtle) {
    document.body.replaceChildren(el('p', { class: 'empty', text: 'Cette application nécessite un contexte sécurisé (HTTPS) et la Web Crypto API.' }));
    return;
  }
  $('tab-login').addEventListener('click', () => switchTab('login'));
  $('tab-register').addEventListener('click', () => switchTab('register'));
  $('form-login').addEventListener('submit', onLogin);
  $('form-register').addEventListener('submit', onRegister);
  const reg = $('form-register');
  const updateRules = () => renderRules($('pwd-rules'), reg.password.value, reg.username.value.trim());
  reg.password.addEventListener('input', updateRules);
  reg.username.addEventListener('input', updateRules);
  updateRules();

  $('btn-logout').addEventListener('click', logout);
  $('btn-security').addEventListener('click', openSecurity);
  $('btn-fingerprint').addEventListener('click', openSecurity);
  $('btn-admin').addEventListener('click', openAdmin);
  $('btn-chat').addEventListener('click', () => { showView('chat'); loadConversations(); });
  $('btn-verify-peer').addEventListener('click', () => trustCurrentPeer(true));
  $('btn-accept-key').addEventListener('click', () => trustCurrentPeer(false));
  $('form-password').addEventListener('submit', onChangePassword);
  $('form-proof').addEventListener('submit', onVerifyProof);
  $('form-search').addEventListener('submit', (e) => e.preventDefault());
  $('search-input').addEventListener('input', onSearchInput);
  $('form-send').addEventListener('submit', onSend);
  $('msg-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); $('form-send').requestSubmit(); }
  });
  $('btn-copy-proof').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(currentProof); toast('Preuve copiée.'); } catch { toast('Copie impossible.'); }
  });
  $('btn-download-proof').addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([currentProof], { type: 'application/json' }));
    const a = el('a', { href: url, download: 'preuve-message.json' });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  restoreSession();
}

init();
