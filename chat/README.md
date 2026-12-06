# Projet: Application Web de Messagerie Sécurisée

## Auteurs
 - Code permanent, PELLE, Victor
 - ROUF30040400, ROUX, Fabien

## Compatibilité

- **Node.js – 22.13 ou plus récent** (version LTS recommandée : 22.x ou 24.x)
- **npm – 10** ou plus récent (fourni avec Node.js)
- Navigateur récent prenant en charge la Web Crypto API : Chrome/Edge ≥ 113, Firefox ≥ 115, Safari ≥ 17
- Testé sous Linux avec Node.js 22.23 et Chromium. Les dépendances natives (`argon2`) sont livrées précompilées pour Windows x64, macOS (Intel/ARM) et Linux.

## Utilisation

### 1. Prérequis

Installez Node.js (version LTS ≥ 22.13) depuis <https://nodejs.org/fr/download>, puis vérifiez l'installation :

```bash
node --version
```

### 2. Installation des dépendances

```bash
cd chat/src/server
```

```bash
npm install
```

### 3. Lancement du serveur

```bash
npm start
```

Ouvrez ensuite **<https://localhost:3443>** dans votre navigateur.

Au premier démarrage, le serveur génère automatiquement un **certificat TLS auto-signé** (dans `src/server/data/certs/`). Le navigateur affiche donc un avertissement : cliquez sur « Paramètres avancés », puis sur « Continuer vers localhost ».

> Pour éviter l'avertissement, vous pouvez utiliser un certificat local de confiance généré avec [mkcert](https://github.com/FiloSottile/mkcert) :
> `mkcert -install && mkcert localhost 127.0.0.1`, puis lancez le serveur avec
> `TLS_CERT=chemin/localhost+1.pem TLS_KEY=chemin/localhost+1-key.pem npm start`.

### 4. Tester la messagerie

1. Ouvrez deux navigateurs (ou une fenêtre normale et une fenêtre de navigation privée).
2. Créez un compte dans chacun (onglet « Inscription »).
3. Recherchez l'autre utilisateur dans la barre de recherche, puis envoyez un message.
4. Avec le bouton « Vérifier l'identité », comparez les empreintes de clé des deux côtés.

### 5. (Optionnel) Créer un administrateur

Inscrivez-vous d'abord via l'interface, puis, dans `chat/src/server` :

```bash
npm run make-admin -- nom_utilisateur
```

Rechargez la page : le bouton « Administration » apparaît. Il permet de désactiver ou de réactiver des comptes.

### Variables d'environnement (facultatives)

| Variable | Défaut | Rôle |
|---|---|---|
| `PORT` | `3443` | Port HTTPS/WSS |
| `HOST` | `localhost` | Interface d'écoute |
| `DATA_DIR` | `src/server/data` | Base SQLite, secret serveur, certificats |
| `ALLOWED_ORIGINS` | `https://localhost:3443,https://127.0.0.1:3443` | Origines acceptées (anti-CSRF / anti-CSWSH) |
| `TLS_CERT`, `TLS_KEY` | certificat auto-généré | Certificat TLS personnalisé |

Pour **réinitialiser** l'application, arrêtez le serveur et supprimez le dossier `src/server/data/`.

---

## Fonctionnalités

- Inscription et connexion avec un mot de passe qui ne quitte jamais le navigateur (modèle « zero-knowledge »).
- Messagerie instantanée 1-à-1 via **WebSocket sécurisé (WSS)**, avec historique et messages hors ligne.
- **Chiffrement de bout en bout** : le serveur ne voit et ne stocke que des messages chiffrés.
- Signature de chaque message, et export ou vérification d'une **preuve de non-répudiation**.
- Vérification des identités par **empreinte de clé**, avec alerte si la clé d'un contact change.
- Changement de mot de passe, avec re-chiffrement des clés et révocation des autres sessions.
- Rôle **administrateur** (RBAC) : gestion des comptes, sans accès au contenu des messages.

## Architecture

```
chat/
├── src/
│   ├── client/                 Frontend (HTML/CSS/JS natif, aucune dépendance)
│   │   ├── index.html
│   │   ├── css/style.css
│   │   └── js/
│   │       ├── app.js          Interface et logique applicative
│   │       ├── crypto.js       Protocole cryptographique (Web Crypto API)
│   │       ├── keystore.js     Stockage des clés non extractibles (IndexedDB)
│   │       ├── api.js          Client HTTP (JSON + jeton CSRF)
│   │       └── encoding.js     Base64 / hexadécimal / UTF-8
│   └── server/                 Backend Node.js
│       ├── server.js           Serveur HTTPS (Express) + WSS
│       ├── ws.js               Relais WebSocket des messages chiffrés
│       ├── routes/auth.js      Inscription, connexion, sessions, mot de passe
│       ├── routes/api.js       Utilisateurs, clés publiques, historique
│       ├── routes/admin.js     Administration (rôle admin)
│       ├── session.js          Sessions côté serveur
│       ├── security.js         En-têtes, CSRF, Origin, limitation de débit, RBAC
│       ├── validation.js       Validation stricte des entrées
│       ├── db.js               SQLite (node:sqlite, requêtes préparées)
│       ├── tls.js / secrets.js Certificat TLS, secret serveur
│       └── scripts/make-admin.js
├── presentation.pdf
└── README.md
```

| Composant | Choix | Justification |
|---|---|---|
| Serveur | Node.js + Express 5 + `ws` | Même langage côté client et serveur ; bibliothèques WebSocket matures |
| Base de données | SQLite (`node:sqlite`) | Exécution locale sans installation ; requêtes préparées |
| Hachage serveur | Argon2id (`argon2`) | Recommandé par l'OWASP ; résistant aux GPU/ASIC (coûteux en mémoire) |
| Cryptographie client | Web Crypto API | Implémentation native et auditée du navigateur, clés non extractibles |

---

## Sécurité

### 1. Inscription et authentification (« zero-knowledge »)

```
Navigateur                                                   Serveur
──────────                                                   ───────
master     = PBKDF2-SHA256(mot de passe, sel aléatoire 128 bits, 600 000 itérations)
authSecret = HKDF-SHA256(master, "securechat/auth/v1")    ──►  stocke Argon2id(authSecret)
wrapKey    = HKDF-SHA256(master, "securechat/keywrap/v1")      (ne quitte jamais le navigateur)
clés privées ECDSA + ECDH ── AES-256-GCM(wrapKey) ──────────►  stocke le trousseau chiffré (opaque)
```

- **Le mot de passe n'est jamais envoyé au serveur**, même via TLS. Le serveur ne reçoit qu'un `authSecret` dérivé, qu'il hache avec **Argon2id** (64 Mio, t = 3). En cas de fuite de la base, un attaquant doit payer PBKDF2 **et** Argon2id pour chaque mot de passe testé.
- La clé `wrapKey`, séparée par HKDF, chiffre les clés privées de l'utilisateur. Le serveur stocke ce trousseau sans pouvoir le déchiffrer, ce qui permet de se connecter depuis n'importe quel navigateur.
- **Protection contre l'énumération des comptes** : pour un compte inexistant, `/api/prelogin` renvoie un sel factice déterministe, calculé par HMAC avec un secret serveur. La connexion d'un compte inexistant exécute aussi une vérification Argon2 factice, pour que le temps de réponse soit identique. Le message d'erreur est toujours le même.
- **Protection contre la force brute** : limitation de débit par adresse IP et verrouillage du compte pendant 15 minutes après 5 échecs. Le coût de PBKDF2 et d'Argon2 ralentit aussi les essais hors ligne.
- **Politique de mot de passe** : au moins 12 caractères, majuscules et minuscules, au moins un chiffre et un symbole, refus des mots de passe courants et du nom d'utilisateur. Elle est appliquée côté client, puisque le serveur ne voit jamais le mot de passe.
- Le client **refuse les paramètres de dérivation affaiblis** (moins de 600 000 itérations) qu'un serveur malveillant pourrait lui envoyer.

### 2. Autorisation

- Toute route de l'API, à part l'inscription et la connexion, exige une session valide.
- Contrôle d'accès aux objets : un utilisateur ne peut lire que les messages dont il est l'émetteur ou le destinataire. Sur le WebSocket, l'émetteur déclaré doit être l'utilisateur de la session, ce qui empêche l'usurpation.
- **RBAC** : les routes `/api/admin/*` sont réservées au rôle `admin`. Un administrateur ne peut pas modifier son propre compte. La désactivation d'un compte révoque immédiatement ses sessions et ferme ses WebSockets.

### 3. Gestion des sessions

| Mesure | Détail |
|---|---|
| Jeton | 256 bits issus d'un générateur aléatoire cryptographique (CSPRNG) ; **seul son hachage SHA-256 est stocké** en base |
| Cookie | `__Host-sid` avec `HttpOnly`, `Secure`, `SameSite=Strict` et `Path=/` : inaccessible au JavaScript, envoyé seulement en HTTPS et jamais par un site tiers |
| Anti-fixation | Nouveau jeton à chaque connexion, et destruction de l'ancienne session |
| Expiration | 30 minutes d'inactivité, et 8 heures de durée de vie maximale |
| Révocation | Déconnexion, changement de mot de passe (révoque les autres sessions), désactivation par un admin ; les WebSockets concernés sont fermés immédiatement |
| CSRF | Jeton synchronisé, lié à la session, envoyé dans l'en-tête `X-CSRF-Token`, plus une vérification de l'en-tête `Origin` et l'obligation d'un `Content-Type: application/json` |
| WebSocket | Authentification par le cookie lors du handshake, vérification de `Origin` (anti Cross-Site WebSocket Hijacking) et revalidation de la session à chaque message |
| Côté client | Les clés privées sont stockées dans IndexedDB sous forme de `CryptoKey` **non extractibles**, et effacées à la déconnexion ou à l'expiration |

### 4. Protocole de communication sécurisé (chiffrement de bout en bout)

TLS (HTTPS/WSS) n'est ici qu'une **couche supplémentaire**. Les messages sont chiffrés et signés dans le navigateur de l'émetteur, et seuls l'émetteur et le destinataire peuvent les lire. Le serveur se contente de relayer et de stocker des données qu'il ne peut pas déchiffrer.

**Clés de chaque utilisateur** (générées dans le navigateur à l'inscription) :

- une paire **ECDSA P-256**, la clé d'identité, qui sert à signer ;
- une paire **ECDH P-256**, qui sert à l'échange de clés. La clé publique ECDH est **signée** par la clé d'identité, ce qui lie les deux clés ; le serveur et les clients vérifient cette signature.

**Envoi d'un message de A vers B :**

```
1. en-tête    H = {v, id: UUIDv4, from: A, to: B, ts}
2. contenu    P = {v, id, from, to, ts, body}
3. signature  σ = ECDSA-P256-SHA256(clé privée de A, "securechat/msg/v1\n" ‖ P)
4. clé de message aléatoire  Km (AES-256)
5. chiffré    C = AES-256-GCM(Km, IV aléatoire 96 bits, {P, σ}, AAD = H)
6. pour chaque participant R ∈ {B, A} (copie pour l'historique de A) :
      paire ECDH éphémère (e, E)
      Z   = ECDH(e, clé publique ECDH de R)
      KEK = HKDF-SHA256(Z, sel = SHA-256(E ‖ clé publique de R), info = "securechat/msgkey/v1|id|R")
      WK  = AES-256-GCM(KEK, IV, Km, AAD = "securechat/keywrap/v1|id|R")
7. enveloppe envoyée via WSS : {H, IV, C, keys: {A: {E, IV, WK}, B: {E, IV, WK}}}
```

**À la réception**, B effectue les étapes suivantes. Si l'une d'elles échoue, le message est affiché comme **rejeté** :

1. Il retrouve Km grâce à sa clé privée ECDH, ce qui vérifie le tag GCM de la clé enveloppée.
2. Il déchiffre C avec l'en-tête H comme données associées, ce qui vérifie le tag GCM du message.
3. Il vérifie la signature σ avec la clé publique **épinglée** de A.
4. Il vérifie que `id`, `from`, `to` et `ts` signés correspondent à l'en-tête.
5. Il rejette les doublons et les messages reçus en direct dont l'horodatage est hors de la fenêtre de ±5 minutes.

| Propriété | Mécanisme |
|---|---|
| **Confidentialité** | AES-256-GCM avec une clé aléatoire par message, transmise par ECDH éphémère-statique (schéma ECIES). Le serveur n'a aucune clé privée. TLS en défense en profondeur |
| **Intégrité** | Tags d'authentification GCM sur le message, l'en-tête (AAD) et la clé enveloppée, plus la signature ECDSA |
| **Authenticité** | Signature ECDSA de l'émetteur, vérifiée avec sa clé publique épinglée ; contrôle de l'émetteur par le serveur à partir de la session |
| **Non-répudiation** | Le contenu et les métadonnées sont signés avec la clé privée de l'auteur, que lui seul possède. Le bouton « preuve » exporte `{payload, sig, signPub}`, qu'un tiers peut vérifier (outil intégré dans « Sécurité ») |
| **Anti-rejeu** | UUID unique (clé primaire côté serveur, ensemble des messages déjà vus côté client), horodatage signé et fenêtre temporelle |
| **Anti-redirection** | Le destinataire fait partie des données signées et de l'AAD : un message destiné à B ne peut pas être présenté comme destiné à C |
| **Séparation des domaines** | Une étiquette de contexte distincte pour chaque usage de HKDF, de signature et d'AAD |

**Confiance dans les clés publiques (attaque de l'homme du milieu par le serveur).** Lors du premier contact, le client épingle l'empreinte de la clé du correspondant (TOFU, *Trust On First Use*), calculée comme SHA-256 des deux clés publiques. Les utilisateurs peuvent comparer leurs empreintes par un autre canal et marquer le contact comme **vérifié**. Si la clé d'un contact change, une alerte s'affiche et **l'envoi est bloqué** jusqu'à une acceptation explicite. Le client vérifie aussi que les clés publiques publiées par le serveur correspondent bien à ses propres clés privées.

Toutes les primitives proviennent de la Web Crypto API du navigateur et du module `crypto` de Node.js : **aucun algorithme cryptographique n'a été implémenté par l'équipe**.

### 5. Contre-mesures face aux vulnérabilités web courantes

| Menace | Contre-mesures |
|---|---|
| Écoute / homme du milieu sur le réseau | Chiffrement de bout en bout, TLS ≥ 1.2, HSTS, cookies `Secure`, vérification des empreintes |
| Serveur compromis ou base volée | Messages chiffrés de bout en bout, mots de passe jamais transmis, Argon2id, trousseau chiffré côté client, jetons de session hachés |
| Injection SQL | Requêtes préparées partout (aucune concaténation), validation par liste blanche |
| XSS | Aucun `innerHTML` (DOM construit avec `textContent`), CSP stricte (`script-src 'self'`, aucun script inline), cookie `HttpOnly`, clés non extractibles |
| CSRF | `SameSite=Strict`, jeton CSRF, vérification de `Origin`, JSON obligatoire |
| Cross-Site WebSocket Hijacking | Vérification de `Origin` au handshake WSS, authentification par la session |
| Clickjacking | `frame-ancestors 'none'` et `X-Frame-Options: DENY` |
| Force brute / bourrage d'identifiants | Limitation de débit, verrouillage de compte, KDF coûteuses, politique de mot de passe |
| Énumération des comptes | Sel factice, temps de réponse constant, message d'erreur générique |
| Vol ou fixation de session | Cookie `HttpOnly`, régénération à la connexion, expiration, révocation |
| Usurpation d'expéditeur | Contrôle de l'émetteur à partir de la session, signature ECDSA vérifiée par le destinataire |
| Rejeu de messages | UUID unique, horodatage signé, fenêtre temporelle |
| Contrôle d'accès défaillant (IDOR) | Filtrage systématique par l'utilisateur de la session, RBAC sur l'administration |
| Déni de service applicatif | Taille maximale des requêtes HTTP (64 Kio) et WS, limitation de débit WS, délais d'expiration HTTP, détection des connexions mortes |
| Fuite d'informations | Erreurs génériques sans trace d'exécution, `X-Powered-By` désactivé, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` sur l'API |

### 6. Limites connues et améliorations possibles

- **Confidentialité persistante partielle** : la clé éphémère de l'émetteur change à chaque message, mais la compromission de la clé ECDH statique du destinataire permettrait de déchiffrer ses anciens messages. Le *Double Ratchet* de Signal (X3DH) apporterait une confidentialité persistante complète.
- **Métadonnées** : le serveur connaît qui parle à qui et quand (mais pas le contenu).
- **Confiance initiale (TOFU)** : sans vérification manuelle des empreintes, un serveur malveillant pourrait substituer une clé lors du tout premier contact.
- **Code client servi par le serveur** : un serveur compromis pourrait servir un JavaScript malveillant. C'est une limite inhérente aux applications web chiffrées de bout en bout ; une extension ou une application native signée la lèverait.
- **Mot de passe oublié** : aucune réinitialisation n'est possible, puisque le serveur ne peut pas déchiffrer les clés. C'est le prix du modèle « zero-knowledge ».
- La non-répudiation suppose que la clé privée de l'auteur n'a pas été compromise.
