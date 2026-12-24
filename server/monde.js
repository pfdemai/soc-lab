// L'entreprise fictive. Domaines en .example et IP publiques de documentation (RFC 5737) :
// rien ici ne peut désigner une vraie machine.
export const ENTREPRISE = 'Lumenor';
export const DOMAINE = 'lumenor.example';

const h = (nom, ip, zone, os, role, critique = false) => ({ nom, ip, zone, os, role, critique });
export const UTILISATEURS = [
  ['c.morel', 'Claire Morel', 'Comptabilité'], ['j.lopez', 'Julien Lopez', 'Commercial'],
  ['s.nguyen', 'Sophie Nguyen', 'Ressources humaines'], ['a.benali', 'Amine Benali', 'Commercial'],
  ['m.durand', 'Marc Durand', 'Production'], ['l.petit', 'Laura Petit', 'Marketing'],
  ['t.rossi', 'Thomas Rossi', 'Comptabilité'], ['e.kowalski', 'Eva Kowalski', 'Juridique'],
  ['n.traore', 'Nadia Traoré', 'Ressources humaines'], ['p.garnier', 'Paul Garnier', 'Production'],
  ['i.schmidt', 'Ines Schmidt', 'Direction'], ['admin.sys', 'Hugo Lemaire', 'Informatique'],
].map(([login, nom, service], i) => ({ login, nom, service, poste: `WKS-${String(i + 1).padStart(2, '0')}` }));

export const HOTES = [
  h('DC01', '10.10.1.10', 'Serveurs', 'Windows Server 2022', 'Contrôleur de domaine et DNS', true),
  h('FS01', '10.10.1.20', 'Serveurs', 'Windows Server 2022', 'Serveur de fichiers', true),
  h('SRV-BACKUP', '10.10.1.30', 'Serveurs', 'Windows Server 2022', 'Sauvegardes'),
  h('SCAN01', '10.10.1.50', 'Serveurs', 'Debian 12', 'Scanner de vulnérabilités'),
  h('WEB01', '10.10.2.10', 'DMZ', 'Ubuntu 24.04', 'Site web public', true),
  h('MAIL01', '10.10.2.20', 'DMZ', 'Debian 12', 'Passerelle de messagerie', true),
  h('VPN01', '10.10.2.30', 'DMZ', 'Appliance', 'Accès distant', true),
  ...UTILISATEURS.map((u, i) => h(u.poste, `10.10.10.${11 + i}`, 'Postes', 'Windows 11', `Poste de ${u.nom}`)),
];
export const hote = (n) => HOTES.find((x) => x.nom === n);
export const parIp = (ip) => HOTES.find((x) => x.ip === ip);

// Comptes de service connus : les désactiver sans raison casse quelque chose.
export const COMPTES_SERVICE = ['svc_backup', 'svc_sql', 'svc_web', 'deploy', 'root'];

export const SITES = [
  ['www.meteo-ouest.example', '192.0.2.10'], ['cdn.bureautique.example', '198.51.100.40'],
  ['mises-a-jour.systeme.example', '203.0.113.15'], ['banque-pro.example', '192.0.2.61'],
  ['visio.reunion.example', '198.51.100.90'], ['actualites.example', '203.0.113.140'],
  ['recherche.example', '192.0.2.120'], ['fournisseur-acier.example', '198.51.100.171'],
];
export const DEPOT_SAUVEGARDE = ['depot.sauvegarde-cloud.example', '192.0.2.200'];

// Ce qu'un analyste trouverait dans la base de connaissances interne : la clé des faux positifs.
export const notesContexte = (c) => [
  ['Scanner de vulnérabilités', `SCAN01 (10.10.1.50) balaie les serveurs chaque nuit, avec des essais de connexion SSH volontairement ratés. Autorisé par l'équipe informatique.`],
  ['Sauvegardes', `SRV-BACKUP lance un script PowerShell encodé signé par l'éditeur (parent : BackupAgent.exe), puis envoie plusieurs gigaoctets vers ${DEPOT_SAUVEGARDE[0]} (${DEPOT_SAUVEGARDE[1]}).`],
  ['Déplacement professionnel', `${c.voyageur.nom} (${c.voyageur.login}) est à Lisbonne cette semaine et travaille par VPN depuis l'hôtel.`],
  ['Antivirus', `L'agent antivirus interroge hash.avcloud.example avec l'empreinte des fichiers. Ses requêtes DNS sont donc longues.`],
  ['Mise à jour de parc', `L'agent d'inventaire s'installe comme service Windows « InventaireAgent » lors de son déploiement.`],
  ['Infolettre', `L'infolettre du syndicat professionnel (infolettre-metallurgie.example) échoue souvent au contrôle SPF. Expéditeur connu.`],
];
