'use strict';
/** Usage : npm run make-admin -- <nom_utilisateur> */
const { db } = require('../db');

const username = String(process.argv[2] || '').trim().toLowerCase();
if (!username) {
  console.error('Usage : npm run make-admin -- <nom_utilisateur>');
  process.exit(1);
}
const r = db.prepare("UPDATE users SET role = 'admin' WHERE username = ?").run(username);
if (r.changes === 0) {
  console.error(`Utilisateur introuvable : ${username} (inscrivez-vous d'abord via l'interface)`);
  process.exit(1);
}
console.log(`${username} est maintenant administrateur (rechargez la page pour afficher le panneau d'administration).`);
