# OWASP Juice Shop – Audit de sécurité et version corrigée

Audit de sécurité d'[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) **v20.5.0**, une boutique en ligne volontairement vulnérable, suivi de la correction des failles dans le code source.

Ce dépôt contient l'application corrigée, le rapport d'audit, une vidéo de démonstration et un script de vérification.

> [!WARNING]
> Projet pédagogique. Seules les failles listées ci-dessous ont été traitées : l'application contient encore d'autres vulnérabilités volontaires. Lancez-la uniquement en local, jamais sur un serveur exposé à Internet.

## Livrables

| Fichier | Contenu |
|---|---|
| [`Rapport_Audit_JuiceShop_FINAL.pdf`](Rapport_Audit_JuiceShop_FINAL.pdf) | Rapport d'audit complet |
| [`Demonst_JuiceShop.mp4`](https://github.com/Yassinemtlb/juice-shop-patched/releases/download/v1.0/Demonst_JuiceShop.mp4) | Démonstration vidéo (à télécharger depuis la Release v1.0) |
| [`verify_fixes.py`](verify_fixes.py) | Script de vérification des correctifs |
| [`forged_token.txt`](forged_token.txt) | JWT forgé, preuve de concept du finding 16 |

## Vulnérabilités corrigées

Les numéros sont ceux du rapport d'audit. Les catégories suivent l'OWASP Top 10 2021.

| N° | Vulnérabilité | CWE | OWASP | Correctif | Fichier |
|:-:|---|---|---|---|---|
| 1 | Injection SQL sur la connexion | CWE-89 | A03 | Requête paramétrée | `routes/login.ts` |
| 2 | Injection SQL (UNION) dans la recherche | CWE-89 | A03 | Requête paramétrée | `routes/search.ts` |
| 3 | IDOR : lecture du panier d'autrui | CWE-639 | A01 | Contrôle du propriétaire, réponse 403 | `routes/basket.ts` |
| 4 | IDOR : modification du panier d'autrui | CWE-639 | A01 | Contrôle du propriétaire avant modification | `routes/basketItems.ts` |
| 6 | Hash du mot de passe exposé dans le JWT | CWE-200 | A01 | `password` et `totpSecret` retirés du jeton | `routes/login.ts` |
| 7 | XSS DOM dans la recherche | CWE-79 | A03 | Suppression de `bypassSecurityTrustHtml` | `search-result.component.ts` |
| 9 | Listing du répertoire `/ftp` | CWE-548 | A01 | Listing désactivé | `server.ts` |
| 10 | Absence de limite de tentatives de connexion | CWE-307 | A07 | 10 requêtes par IP toutes les 5 minutes | `server.ts` |
| 11 | Listing du répertoire `/support/logs` | CWE-548 | A01 | Listing désactivé | `server.ts` |
| 13 | Données sensibles renvoyées au changement de mot de passe | CWE-200 | A01 | Réponse limitée à `id`, `username`, `email`, `role` | `routes/changePassword.ts` |
| 14 | Politique de mot de passe faible | CWE-521 | A07 | 10 caractères minimum, vérifiés côté serveur | `models/user.ts` |
| 15 | SSRF via l'URL de l'image de profil | CWE-918 | A10 | Blocage des adresses locales et privées | `routes/profileImageUrlUpload.ts` |
| 16 | Confusion d'algorithme JWT (RS256 → HS256) | CWE-347 | A02 | Algorithme imposé : RS256 | `lib/insecurity.ts` |
| 17 | Zip Slip à l'envoi d'archives | CWE-22 | A01 | Écriture limitée à `uploads/complaints` | `routes/fileUpload.ts` |

L'accès à `/rest/admin/application-version` et `/rest/admin/application-configuration` est également réservé aux administrateurs (`server.ts`).

### Exemple : injection SQL sur la connexion

Avant, les données saisies étaient insérées directement dans la requête :

```ts
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
```

Après, elles sont transmises séparément et ne peuvent plus modifier la requête :

```ts
models.sequelize.query(
  'SELECT * FROM Users WHERE email = $1 AND password = $2 AND deletedAt IS NULL',
  { bind: [req.body.email, security.hash(req.body.password)], model: UserModel, plain: true }
)
```

## Installation

Prérequis : [Git](https://git-scm.com) et [Node.js](https://nodejs.org) 22 à 26.

```bash
git clone https://github.com/Yassinemtlb/juice-shop-patched.git
cd juice-shop-patched
npm install
npm start
```

L'application est disponible sur <http://localhost:3000>.

## Vérifier les correctifs

Application démarrée, dans un second terminal :

```bash
python verify_fixes.py
```

## Limites connues

- Certains challenges de Juice Shop ne peuvent plus être résolus, puisque les failles correspondantes sont corrigées.
- Les tests du projet d'origine qui attendent le comportement vulnérable peuvent échouer.
- L'interface lit sa configuration via `/rest/admin/application-configuration`. Cette route étant réservée aux administrateurs, certains éléments personnalisés peuvent manquer pour les autres utilisateurs.
- Les JWT restent valables 6 heures.

## Cadre légal

Les tests ont été réalisés sur une instance locale, dans un but pédagogique. N'utilisez jamais ces techniques sur un système sans autorisation écrite de son propriétaire.

## Crédits et licence

- Application d'origine : [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), © Björn Kimminich et les contributeurs d'OWASP Juice Shop.
- Audit et correctifs : [Yassinemtlb](https://github.com/Yassinemtlb)

Distribué sous licence MIT, comme le projet d'origine. Voir [`LICENSE`](LICENSE). Ce dépôt n'est pas affilié à l'OWASP.
