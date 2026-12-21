\# Politique de gestion des sessions



\## Objectif

Garantir la confidentialité et la validité des sessions

utilisateurs de l'application OWASP Juice Shop.



\## Exigences de sécurité

\- Expiration du JWT après 15 minutes.

\- Expiration après 15 minutes d'inactivité.

\- Durée maximale de session de 8 heures.

\- Révocation immédiate après déconnexion.

\- Révocation des anciennes sessions après changement

&#x20; de mot de passe.

\- Vérification systématique de la signature JWT.

\- Refus des jetons expirés avec HTTP 401.

\- Interdiction de journaliser les jetons complets.



\## Classification

OWASP A07:2021

CWE-613 : Insufficient Session Expiration

