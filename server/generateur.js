import { UTILISATEURS, HOTES, SITES, DEPOT_SAUVEGARDE, DOMAINE, hote } from './monde.js';
import { SCENARIOS, contexte, choisir, sshLigne, sysmon, web, vpn, dnsq, proxy, win } from './scenarios.js';

export function alea(graine) {
  let a = graine >>> 0;
  return () => { a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}
const kv = (f) => Object.entries(f).map(([k, v]) => `${k}=${/[\s"]/.test(String(v)) ? JSON.stringify(v) : v}`).join(' ');
const mois = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
export function evenement(t, sourcetype, host, champs, brut) {
  const d = new Date(t * 1000), p = (n) => String(n).padStart(2, '0');
  const tete = `${mois[d.getMonth()]} ${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())} ${host}`;
  return { _time: Math.round(t * 1000) / 1000, sourcetype, host, ...champs, _raw: `${tete} ${brut ?? kv(champs)}` };
}

const CLIENTS = ['192.0.2.80', '198.51.100.61', '203.0.113.99', '192.0.2.171', '198.51.100.140', '203.0.113.22'];
const PAGES = ['/', '/catalogue.php?cat=3', '/produit.php?id=12', '/produit.php?id=48', '/contact.php', '/images/logo.png', '/fiche.php?ref=A12', '/style.css'];
const PROCESSUS = [['explorer.exe', 'WINWORD.EXE', '"WINWORD.EXE" /n'], ['explorer.exe', 'EXCEL.EXE', '"EXCEL.EXE" /dde'], ['explorer.exe', 'msedge.exe', 'msedge.exe --profile-directory=Default'], ['services.exe', 'svchost.exe', 'svchost.exe -k netsvcs'], ['explorer.exe', 'powershell.exe', 'powershell.exe Get-ChildItem'], ['explorer.exe', 'Teams.exe', 'Teams.exe']];

// Un événement ordinaire, choisi au hasard. `coupe` dit si une machine est isolée ou un compte désactivé.
export function bruit(r, e, t, coupe = () => false) {
  const un = (a) => a[Math.floor(r() * a.length)]; const u = un(UTILISATEURS), ip = hote(u.poste).ip, x = r();
  if (x < 0.74 && (coupe('isolate_host', u.poste) || coupe('disable_user', u.login))) return;
  if (x < 0.2) { const [d, i] = un(SITES); dnsq(e, t, u, d, i, coupe('block_domain', d)); }
  else if (x < 0.42) { const [d, i] = un(SITES); proxy(e, t, u, d, i, r() < 0.9 ? 'GET' : 'POST', un(['/', '/actus', '/api/etat', '/fichiers/doc.pdf']), { user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', bytes_out: 300 + Math.floor(r() * 2500), bytes_in: 900 + Math.floor(r() * 90000), ...(coupe('block_domain', d) || coupe('block_ip', i) ? { action: 'blocked', status: 403 } : {}) }); }
  else if (x < 0.53) { if (!coupe('isolate_host', 'DC01')) win(e, t, 'DC01', { EventCode: 4769, user: u.login, service: un(['krbtgt', 'FS01$', 'MAIL01$', 'svc_web']), ticket_encryption: '0x12', src_ip: ip, action: 'success' }); }
  else if (x < 0.64) win(e, t, un(['FS01', 'DC01']), { EventCode: 4624, user: u.login, logon_type: 3, src_ip: ip, action: 'success' });
  else if (x < 0.74) { const [p, q, l] = un(PROCESSUS); sysmon(e, t, u, p, q, l); }
  else if (x < 0.88) { if (!coupe('isolate_host', 'WEB01')) web(e, t, un(CLIENTS), 'GET', un(PAGES), r() < 0.96 ? 200 : 404, 'Mozilla/5.0 (Macintosh; Intel Mac OS X)', 400 + Math.floor(r() * 30000)); }
  else if (x < 0.93) { const d = un(['fournisseur-acier.example', 'banque-pro.example', 'actualites.example', DOMAINE]); if (!coupe('isolate_host', 'MAIL01')) e(t, 'mail', 'MAIL01', { sender: `contact@${d}`, sender_domain: d, recipient: `${u.login}@${DOMAINE}`, subject: un(['Votre commande', 'Compte rendu', 'Relance', 'Réunion de jeudi', 'Devis']), spf: 'pass', src_ip: '192.0.2.44', dest_ip: '10.10.2.20', dest_port: 25, action: 'delivered' }); }
  else if (x < 0.99) e(t, 'firewall', 'FW01', { src_ip: un(CLIENTS), dest_ip: un(['10.10.2.10', '10.10.2.20', '10.10.2.30']), dest_port: un([23, 445, 3389, 8080]), direction: 'inbound', action: 'blocked', bytes_out: 0 });
  else e(t, 'linux:auth', 'WEB01', { app: 'CRON', action: 'success', user: 'root', command: '/usr/lib/sysstat/sa1' }, 'CRON[911]: (root) CMD (/usr/lib/sysstat/sa1 1 1)');
}

// Activités légitimes qui déclenchent des alertes : tout l'intérêt du tri.
function fauxPositifs(c, etiq, fin) {
  const { r } = c, scan = '10.10.1.50', t = (h) => fin - h * 3600;
  let e = etiq('fp:scan'); [21, 22, 23, 25, 80, 88, 110, 135, 139, 143, 389, 443, 445, 636, 1433, 3306, 3389, 5432, 5985, 8080].forEach((p, i) => ['10.10.1.10', '10.10.1.20', '10.10.2.10'].forEach((d, k) => e(t(13) + i * 3 + k, 'firewall', 'FW01', { src_ip: scan, dest_ip: d, dest_port: p, direction: 'internal', action: 'allowed', bytes_out: 60 })));
  for (let i = 0; i < 32; i++) sshLigne(e, t(13) + 120 + i * 5, false, 'audit-scan', scan, 33000 + i);
  e = etiq('fp:oubli'); const d = c.distrait; for (let i = 0; i < 7; i++) win(e, t(9) + i * 14, 'DC01', { EventCode: 4625, user: d.login, logon_type: 2, src_ip: hote(d.poste).ip, reason: 'mot de passe incorrect', action: 'failure' }); win(e, t(9) + 130, 'DC01', { EventCode: 4624, user: d.login, logon_type: 2, src_ip: hote(d.poste).ip, action: 'success' });
  e = etiq('fp:sauvegarde'); const enc = Buffer.from('Start-BackupJob -Name Nuit -Verify $true', 'utf16le').toString('base64');
  sysmon(e, t(17), 'SRV-BACKUP', 'BackupAgent.exe', 'powershell.exe', `powershell.exe -NoProfile -enc ${enc}`);
  for (let i = 0; i < 18; i++) e(t(17) + 60 + i * 100, 'firewall', 'FW01', { src_ip: '10.10.1.30', dest_ip: DEPOT_SAUVEGARDE[1], dest_port: 443, direction: 'outbound', action: 'allowed', bytes_out: 180e6 + Math.floor(r() * 9e7) });
  e = etiq('fp:voyage'); vpn(e, t(8), c.voyageur, '198.51.100.9', 'PT', true); vpn(e, t(4.5), c.voyageur, '198.51.100.9', 'PT', true);
  e = etiq('fp:service'); win(e, t(11), 'FS01', { EventCode: 7045, user: 'admin.sys', service_name: 'InventaireAgent', image_path: 'C:\\Program Files\\Inventaire\\agent.exe' });
  e = etiq('fp:antivirus'); const av = c.melange(UTILISATEURS.filter((u) => u.poste !== c.dns.victime.poste))[0]; for (let i = 0; i < 28; i++) dnsq(e, t(12) + i * 900, av, `${Array.from({ length: 40 }, () => Math.floor(r() * 16).toString(16)).join('')}.hash.avcloud.example`, '192.0.2.250');
  e = etiq('fp:infolettre'); UTILISATEURS.slice(0, 5).forEach((u, i) => e(t(7) + i, 'mail', 'MAIL01', { sender: 'lettre@infolettre-metallurgie.example', sender_domain: 'infolettre-metallurgie.example', recipient: `${u.login}@${DOMAINE}`, subject: 'La lettre de la métallurgie', spf: 'fail', src_ip: '203.0.113.180', dest_ip: '10.10.2.20', dest_port: 25, action: 'delivered' }));
}
export const EXPLICATIONS = {
  'fp:scan': 'C\'est le scanner autorisé SCAN01. Son balayage nocturne figure dans le contexte interne.', 'fp:oubli': 'Quelques échecs depuis son propre poste, puis une réussite : un mot de passe oublié, pas une attaque.',
  'fp:sauvegarde': 'C\'est la sauvegarde de SRV-BACKUP : parent BackupAgent.exe et destination connus.', 'fp:voyage': 'Déplacement professionnel à Lisbonne, annoncé dans le contexte interne.', 'fp:service': 'Déploiement de l\'agent d\'inventaire par l\'équipe informatique.',
  'fp:antivirus': 'L\'antivirus interroge son service en ligne avec des empreintes de fichiers, d\'où ces longues requêtes.', 'fp:infolettre': 'Expéditeur connu dont le SPF est mal configuré. Gênant, mais sans danger.',
};

export function campagne(graine, fin) {
  const r = alea(graine); const c = choisir(contexte(r), UTILISATEURS); const tout = [];
  const etiq = (label) => (...a) => tout.push([evenement(...a), label]);
  const debut = fin - 24 * 3600, e = etiq(null);
  for (let t = debut; t < fin;) { const h = new Date(t * 1000).getHours(); const actif = h >= 8 && h < 19 ? 9 : h >= 6 && h < 22 ? 18 : 40; t += actif * (0.3 + r() * 1.4); if (t < fin) bruit(r, e, t); }
  for (const u of UTILISATEURS) if (u !== c.voyageur && r() < 0.6) vpn(e, debut + r() * 86000, u, CLIENTS[Math.floor(r() * 6)], 'FR', true);
  // Deux applications bavardes mais irrégulières : compter les requêtes ne suffit pas à trouver la balise.
  for (const u of c.melange(UTILISATEURS.filter((x) => x !== c.c2.victime)).slice(0, 2)) for (let t = fin - 8 * 3600, i = 0; i < 95; i++) { t += 20 + r() * 480; if (t < fin) proxy(e, t, u, SITES[4][0], SITES[4][1], 'GET', '/api/presence', { user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' }); }
  for (const s of SCENARIOS) s.generer(c, etiq(s.id), fin);
  fauxPositifs(c, etiq, fin);
  tout.sort((a, b) => a[0]._time - b[0]._time);
  return { c, tout };
}
