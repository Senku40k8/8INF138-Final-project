/**
 * Stockage local des clés privées dans IndexedDB.
 * Les CryptoKey sont NON extractibles : même un script malveillant exécuté dans la page
 * ne peut pas lire leur valeur (il ne pourrait que les utiliser pendant son exécution).
 * Le trousseau est effacé à la déconnexion et à l'expiration de la session.
 */
const DB_NAME = 'securechat';
const STORE = 'identity';

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx(mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => { db.close(); resolve(req && req.result); };
    t.onerror = () => { db.close(); reject(t.error); };
  });
}

export const saveIdentity = (username, identity) => tx('readwrite', (s) => s.put(identity, username));
export const loadIdentity = (username) => tx('readonly', (s) => s.get(username));
export const clearIdentities = () => tx('readwrite', (s) => s.clear());
