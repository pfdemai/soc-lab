# SOC Lab : brief

- **Objectif** : s'entraîner au métier d'analyste SOC (tri d'alertes, enquête, réponse, scripting, détection, réseau) sur des données fictives.
- **Livrable** : une console web servie par le Mac (Node, sans dépendance), joignable depuis le tailnet, pensée pour un ordinateur portable.
- **Réussite vérifiable** : `npm test` prouve que chaque question a une réponse trouvable dans les logs ; les actions de réponse arrêtent réellement les attaques en cours dans la simulation ; le site répond sur l'adresse Tailscale.
- **Hors périmètre** : capture du vrai réseau (demande sudo), exécution de code sur le Mac, exposition à Internet, vrai Wazuh/Elastic (8 Go de mémoire).
- **Décisions (2026-12-24)** : projet séparé de cybergame ; Python dans le navigateur ; ordinateur portable d'abord ; indices à la demande et rapport au format soc-portfolio.
