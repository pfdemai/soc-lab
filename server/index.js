import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Lab, Refus } from './lab.js';
import { ErreurSpl } from './spl.js';
import { capture } from './pcap.js';

const RACINE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC = path.join(RACINE, 'public');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.wasm': 'application/wasm', '.zip': 'application/zip', '.json': 'application/json' };
const ENTETES = {
  // connect-src 'self' empêche aussi Python de joindre Internet depuis la page.
  'Content-Security-Policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
};
// Refuse les noms d'hôte étrangers (DNS rebinding) : seuls le Mac et le tailnet sont servis.
const hoteOk = (h = '') => { const n = h.replace(/:\d+$/, '').toLowerCase(); return ['localhost', '127.0.0.1'].includes(n) || /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/.test(n) || /^[a-z0-9-]+(\.[a-z0-9-]+)*\.ts\.net$/.test(n) || n === os.hostname().toLowerCase().split('.')[0] || (process.env.SOC_HOTE ?? '').toLowerCase() === n && n !== ''; };

export function creerServeur(lab) {
  let vu = 0;
  const json = (res, code, o) => { const b = JSON.stringify(o); res.writeHead(code, { ...ENTETES, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(b); };
  const corps = (req) => new Promise((ok, non) => { let n = 0; const m = []; req.on('data', (d) => { n += d.length; if (n > 200000) { non(new Refus('Envoi trop volumineux.')); req.destroy(); } else m.push(d); }); req.on('end', () => { try { const o = JSON.parse(Buffer.concat(m).toString() || '{}'); ok(o && typeof o === 'object' ? o : {}); } catch { non(new Refus('JSON incorrect.')); } }); req.on('error', non); });
  const fichier = (res, nom, type, data) => { res.writeHead(200, { ...ENTETES, 'Content-Type': type, 'Content-Disposition': `attachment; filename="${nom}"`, 'Cache-Control': 'no-store' }); res.end(data); };

  const serveur = http.createServer(async (req, res) => {
    try {
      if (!hoteOk(req.headers.host)) { res.writeHead(421, ENTETES); return res.end('Hôte refusé'); }
      const u = new URL(req.url, 'http://x'), p = u.pathname.split('/').slice(1).map(decodeURIComponent);
      if (p[0] !== 'api') return statique(req, res, u.pathname);
      vu = Date.now();
      if (req.method === 'GET') {
        const [, a, b, c] = p; const n = (k) => (u.searchParams.has(k) ? Number(u.searchParams.get(k)) : undefined);
        if (a === 'etat') return json(res, 200, lab.resume());
        if (a === 'alertes' && b && c === 'preuves') return json(res, 200, lab.preuvesAlerte(b));
        if (a === 'alertes' && b) return json(res, 200, lab.vueAlerte(lab.trouver(b)));
        if (a === 'reseau') return json(res, 200, lab.reseau({ de: n('de'), a: n('a') }));
        if (a === 'dossiers' && c === 'rapport.md') return fichier(res, `${b}-${new Date().toLocaleDateString('sv-SE')}.md`, 'text/markdown; charset=utf-8', lab.rapport(b));
        if (a === 'dossiers') return json(res, 200, lab.dossiers());
        if (a === 'regles') return json(res, 200, lab.regles());
        if (a === 'exercices') return json(res, 200, lab.exercices());
        if (a === 'journaux' && b) { res.writeHead(200, { ...ENTETES, 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(lab.journal(b)); }
        if (a === 'c2.pcap') return fichier(res, 'c2.pcap', 'application/vnd.tcpdump.pcap', capture(lab.c, lab.etat.fin));
      } else if (req.method === 'POST') {
        // Un site tiers ouvert dans le même navigateur ne doit pas pouvoir agir ici.
        if (!/^application\/json\b/.test(req.headers['content-type'] ?? '')) return json(res, 415, { erreur: 'JSON attendu.' });
        if (req.headers.origin && req.headers.origin !== `http://${req.headers.host}` && req.headers.origin !== `https://${req.headers.host}`) return json(res, 403, { erreur: 'Origine refusée.' });
        const o = await corps(req), [, a, b, c] = p;
        const r = a === 'recherche' ? lab.rechercher(o) : a === 'alertes' && b ? lab.traiterAlerte(b, o)
          : a === 'actions' && c === 'lever' ? lab.lever(b) : a === 'actions' ? lab.agir(o)
          : a === 'dossiers' && c === 'reponse' ? lab.repondre(b, o) : a === 'dossiers' && c === 'indice' ? lab.indice(b, o) : a === 'dossiers' && c === 'notes' ? lab.annoter(b, o) : a === 'dossiers' && c === 'preuve' ? lab.preuve(b, o) : a === 'dossiers' && c === 'clore' ? lab.clore(b)
          : a === 'regles' && b === 'tester' ? lab.testerRegle(o) : a === 'regles' && c === 'supprimer' ? lab.supprimerRegle(b) : a === 'regles' ? lab.creerRegle(o)
          : a === 'exercices' && b === 'valider' ? lab.valider(o) : a === 'exercices' && b === 'code' ? lab.garderCode(o)
          : a === 'campagne' ? (lab.nouvelle(), { ok: true }) : null;
        if (r) return json(res, 200, r);
      }
      json(res, 404, { erreur: 'Adresse inconnue.' });
    } catch (e) {
      if (e instanceof Refus || e instanceof ErreurSpl || e instanceof URIError || e instanceof SyntaxError) return json(res, 400, { erreur: e.message });
      console.error(e); if (!res.headersSent) json(res, 500, { erreur: 'Erreur interne. Détail dans data/serveur.log.' }); else res.end();
    }
  });
  function statique(req, res, chemin) {
    const f = path.join(PUBLIC, path.normalize(decodeURIComponent(chemin === '/' ? '/index.html' : chemin)));
    if (!f.startsWith(PUBLIC + path.sep) || !fs.existsSync(f) || !fs.statSync(f).isFile()) { res.writeHead(404, ENTETES); return res.end('Introuvable'); }
    const fige = chemin.startsWith('/vendor/');
    res.writeHead(200, { ...ENTETES, 'Content-Type': TYPES[path.extname(f)] ?? 'application/octet-stream', 'Cache-Control': fige ? 'public, max-age=604800' : 'no-cache' }); if (req.method === 'HEAD') return res.end(); fs.createReadStream(f).pipe(res);
  }
  // Le monde n'avance que si quelqu'un regarde : le Mac ne travaille pas pour rien.
  const horloge = setInterval(() => { if (Date.now() - vu < 90000) try { lab.battre(); } catch (e) { console.error(e); } }, 3000);
  serveur.on('close', () => clearInterval(horloge));
  return serveur;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const PORT = Number(process.env.PORT) || 3090; const lab = new Lab(process.env.SOC_DATA ?? path.join(RACINE, 'data'));
  const ouverts = new Set(); const app = creerServeur(lab);
  const ipTailscale = () => Object.values(os.networkInterfaces()).flat().find((i) => i.family === 'IPv4' && /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(i.address))?.address;
  const ouvrir = (ip) => {
    if (!ip || ouverts.has(ip)) return; ouverts.add(ip); const s = http.createServer((q, r) => app.emit('request', q, r));
    s.on('error', (e) => { ouverts.delete(ip); console.error(`${ip}:${PORT} ${e.code}`); }); s.on('close', () => ouverts.delete(ip)); s.listen(PORT, ip, () => console.log(`SOC Lab sur http://${ip}:${PORT}`));
  };
  // Jamais 0.0.0.0 : le réseau local et le Wi-Fi n'y ont pas accès. On réessaie tant que Tailscale n'est pas prêt.
  ouvrir('127.0.0.1'); ouvrir(ipTailscale()); setInterval(() => ouvrir(ipTailscale()), 30000);
}
