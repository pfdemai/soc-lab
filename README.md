# SOC Lab

Console d'analyste SOC pour s'entraîner à la défense, sur une entreprise entièrement fictive. Les attaques continuent en direct tant qu'on ne les arrête pas.

![Vue d'ensemble : alertes à trier et avancement des dossiers](docs/captures/veille.png)

## Ce qu'on y fait

- **Trier des alertes** où se mêlent attaques et activités légitimes (scanner autorisé, sauvegarde, déplacement professionnel).
- **Chercher dans les logs** avec un sous-ensemble du SPL de Splunk.
- **Suivre le réseau** : carte des échanges, volumes, intervalles, et une capture `.pcap` à ouvrir dans Wireshark.
- **Répondre** : bloquer, isoler, nettoyer, désactiver. La simulation en tient compte, et une mauvaise cible a un coût.
- **Résoudre 6 dossiers** : force brute SSH, hameçonnage, balise C2, injection SQL et web shell, Kerberoasting, exfiltration DNS. Chacun produit un rapport Markdown.
- **Écrire des scripts** Python (dans le navigateur) et fouiller des fichiers dans un terminal simulé.
- **Écrire des règles de détection**, testées contre toute la campagne pour mesurer leurs faux positifs.

Chaque campagne tire au sort les attaquants, les victimes et les réponses.

| Alerte et preuves | Recherche |
|---|---|
| ![Détail d'une alerte](docs/captures/alertes.png) | ![Courbes par source de logs](docs/captures/recherche.png) |
| **Réseau** | **Dossier d'enquête** |
| ![Carte des échanges](docs/captures/reseau.png) | ![Questions, indices et notes](docs/captures/dossier.png) |
| **Scripts Python** | **Règles de détection** |
| ![Éditeur Python](docs/captures/scripts.png) | ![Test d'une règle](docs/captures/detection.png) |

## Lancer

Il faut Node 20 ou plus récent. Aucune dépendance npm à installer.

```bash
npm start    # http://127.0.0.1:3090
npm test
```

Si Tailscale est actif, le lab écoute aussi sur l'adresse Tailscale de la machine : `http://100.x.y.z:3090`. Réglages possibles : `PORT`, `SOC_DATA` (dossier de progression), `SOC_HOTE` (nom de machine accepté en plus).

## Organisation

| Fichier | Rôle |
|---|---|
| `server/monde.js` | L'entreprise : machines, comptes, contexte interne |
| `server/scenarios.js` | Les six attaques : traces, direct, questions, mesures, correction (**contient les solutions**) |
| `server/generateur.js` | Bruit de fond et faux positifs |
| `server/spl.js` | Moteur de recherche |
| `server/regles.js` | Règles livrées, exercices de détection et de script |
| `server/lab.js` | État, alertes, réponse à incident, score, rapport |
| `public/python.js` | Python dans le navigateur |
| `data/` | Progression et archives, hors git |

## Sécurité

- Le serveur écoute sur `127.0.0.1` et l'adresse Tailscale, jamais sur le réseau local.
- Il n'y a pas de mot de passe : l'accès repose sur le tailnet. Ne pas l'exposer à Internet.
- Python tourne dans le navigateur, sans accès à la machine hôte. Une politique CSP bloque Internet.
- Les noms d'hôte et origines étrangers sont refusés (DNS rebinding, requêtes intersites).
- Tout est fictif : domaines en `.example`, adresses publiques de documentation (RFC 5737).

## Service permanent sur macOS

Créer un LaunchAgent `fr.soclab.serveur` qui lance `node server/index.js`, puis :

```bash
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/fr.soclab.serveur.plist   # mettre en route
launchctl kickstart -k gui/$(id -u)/fr.soclab.serveur                             # redémarrer
launchctl bootout gui/$(id -u)/fr.soclab.serveur                                  # arrêter
```

## Crédits

Code écrit avec Claude Code. `public/vendor/pyodide` contient [Pyodide](https://github.com/pyodide/pyodide) 314.0.8, non modifié, sous licence MPL-2.0.
