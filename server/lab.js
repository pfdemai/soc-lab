import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomInt } from 'node:crypto';
import { HOTES, UTILISATEURS, COMPTES_SERVICE, ENTREPRISE, hote, parIp, notesContexte } from './monde.js';
import { campagne, evenement, bruit, alea, EXPLICATIONS } from './generateur.js';
import { SCENARIOS, scenario } from './scenarios.js';
import { REGLES, DEFIS_DETECTION, EXERCICES, indicateurs } from './regles.js';
import { executer, sources, nettoyer, ErreurSpl } from './spl.js';

export class Refus extends Error {}
const refus = (m) => { throw new Refus(m); };
const texte = (v, max = 4000) => (typeof v === 'string' ? v.slice(0, max) : refus('Valeur manquante.'));
const norme = (s) => String(s).trim().toLowerCase().replace(/^["'`]|["'`]$/g, '').replace(/\s+/g, ' ');
const minus = (s) => s[0].toLowerCase() + s.slice(1);
const MAX_DIRECT = 20000;

export const ACTIONS = {
  block_ip: { nom: 'Bloquer une adresse IP', cible: 'ip', effet: 'Le pare-feu refuse tout échange avec cette adresse.' },
  block_domain: { nom: 'Bloquer un domaine', cible: 'domaine', effet: 'Le DNS et le proxy refusent ce domaine.' },
  isolate_host: { nom: 'Isoler une machine', cible: 'hote', effet: 'La machine est coupée du réseau. Ce qu\'elle fait tourner s\'arrête pour tout le monde.' },
  clean_host: { nom: 'Nettoyer une machine', cible: 'hote', effet: 'Supprime les fichiers déposés et les persistances.' },
  reset_user: { nom: 'Réinitialiser un mot de passe', cible: 'compte', effet: 'Le mot de passe change et les sessions ouvertes sont fermées.' },
  disable_user: { nom: 'Désactiver un compte', cible: 'compte', effet: 'Plus aucune connexion possible avec ce compte.' },
  purge_mail: { nom: 'Retirer un courriel des boîtes', cible: 'domaine', effet: 'Retire de toutes les boîtes les courriels envoyés par ce domaine.' },
};

export class Lab {
  constructor(dossier) {
    this.dossier = dossier; fs.mkdirSync(dossier, { recursive: true });
    this.fEtat = path.join(dossier, 'etat.json'); this.fDirect = path.join(dossier, 'direct.jsonl');
    let etat = null;
    try { etat = JSON.parse(fs.readFileSync(this.fEtat, 'utf8')); } catch (e) {
      // Un fichier abîmé est mis de côté, jamais écrasé.
      if (e.code !== 'ENOENT') fs.renameSync(this.fEtat, `${this.fEtat}.illisible-${Date.now()}`);
    }
    if (etat) this.charger(etat); else this.nouvelle();
  }
  nouvelle(graine = randomInt(1, 2 ** 31)) {
    if (fs.existsSync(this.fEtat)) { const a = path.join(this.dossier, 'archives'); fs.mkdirSync(a, { recursive: true }); fs.renameSync(this.fEtat, path.join(a, `etat-${Date.now()}.json`)); }
    fs.rmSync(this.fDirect, { force: true });
    this.charger({ graine, fin: Math.floor(Date.now() / 1000), actions: [], alertes: {}, dossiers: {}, regles: [], exercices: {}, defis: {}, code: {}, penalites: 0 }); this.sauver();
  }
  charger(etat) {
    this.etat = etat; const { c, tout } = campagne(etat.graine, etat.fin); this.c = c; this.verite = []; this.ev = [];
    for (const [e, l] of tout) this.pousser(e, l);
    this.nBase = this.ev.length; this.r = alea(etat.graine ^ (Date.now() >>> 0)); this.prochain = {}; this.cacheAlertes = null;
    if (fs.existsSync(this.fDirect)) {
      const l = fs.readFileSync(this.fDirect, 'utf8').split('\n').filter(Boolean).slice(-MAX_DIRECT); let abimees = 0;
      for (const x of l) { try { const [e, v] = JSON.parse(x); this.pousser(e, v); } catch { abimees++; } }
      if (abimees) console.warn(`${abimees} ligne(s) illisible(s) ignorée(s) dans direct.jsonl`);
      fs.writeFileSync(this.fDirect, l.map((x) => x + '\n').join(''));
    }
  }
  sauver() { const t = `${this.fEtat}.tmp`; fs.writeFileSync(t, JSON.stringify(this.etat)); fs.renameSync(t, this.fEtat); }
  pousser(e, l) { e._id = this.ev.length; this.ev.push(e); this.verite.push(l); }
  actif = (type, cible) => this.etat.actions.some((a) => !a.leve && a.type === type && norme(a.cible) === norme(cible));

  // ---------- direct ----------
  emettre(lot) {
    if (!lot.length) return;
    lot.sort((a, b) => a[0]._time - b[0]._time); let ligne = '';
    for (const [e, l] of lot) { ligne += JSON.stringify([e, l]) + '\n'; this.pousser(e, l); }
    fs.appendFileSync(this.fDirect, ligne); this.cacheAlertes = null;
    if (this.ev.length - this.nBase > MAX_DIRECT * 1.2) this.charger(this.etat);
  }
  battre(t = Date.now() / 1000) {
    const lot = []; const etiq = (l) => (...a) => lot.push([evenement(...a), l]);
    for (let i = 0, n = Math.floor(this.r() * 3); i < n; i++) bruit(this.r, etiq(null), t - this.r() * 2, this.actif);
    for (const s of SCENARIOS) {
      this.prochain[s.id] ??= t + 5 + this.r() * 25;
      if (t >= this.prochain[s.id]) { this.prochain[s.id] = t + (s.pasDe?.(this.c) ?? s.pas); s.direct(this.c, etiq(s.id), t, this.actif); }
    }
    this.emettre(lot);
  }

  // ---------- recherche ----------
  fenetre(de, a) { const x = Number.isFinite(de) ? de : -Infinity, y = Number.isFinite(a) ? a : Infinity; const o = []; for (let i = this.ev.length - 1; i >= 0; i--) { const t = this.ev[i]._time; if (t >= x && t <= y) o.push(this.ev[i]); } return o.sort((p, q) => q._time - p._time); }
  rechercher({ q, de, a, max = 500 }) {
    const debut = performance.now(); const r = executer(texte(q ?? ''), this.fenetre(de, a)); const ms = Math.round(performance.now() - debut);
    const n = Math.min(Math.max(1, Number(max) || 500), 20000);
    return { type: r.cols ? 'table' : 'evenements', colonnes: r.cols, lignes: r.rows.slice(0, n).map((x) => nettoyer(x, r.cols)), total: r.rows.length, ms };
  }
  bande() {
    const t0 = this.etat.fin - 86400, t1 = Math.max(this.ev.at(-1)._time, this.etat.fin), n = 144, pas = (t1 - t0) / n; const v = Array(n).fill(0);
    for (const e of this.ev) v[Math.min(n - 1, Math.max(0, Math.floor((e._time - t0) / pas)))]++;
    return { de: t0, a: t1, valeurs: v };
  }

  // ---------- alertes ----------
  juger(ids) { const n = {}; for (const i of ids) { const l = this.verite[i] ?? 'bruit'; n[l] = (n[l] ?? 0) + 1; } return Object.entries(n).sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'bruit'; }
  toutesAlertes() {
    if (this.cacheAlertes) return this.cacheAlertes;
    const out = [], ev = this.fenetre();
    for (const regle of [...REGLES, ...this.etat.regles]) {
      let r; try { r = executer(regle.spl, ev); } catch (e) { if (!(e instanceof ErreurSpl)) throw e; continue; }
      const vus = new Set();
      for (const l of r.rows) {
        const cle = String(l[regle.cle] ?? 'sans clé'); if (vus.has(cle)) continue; vus.add(cle); if (vus.size > 30) break;
        const ids = sources(l); let premier = Infinity, dernier = 0; for (const i of ids) { const t = this.ev[i]._time; if (t < premier) premier = t; if (t > dernier) dernier = t; }
        out.push({ id: createHash('sha1').update(`${regle.id}|${cle}`).digest('hex').slice(0, 10), regle: regle.id, titre: regle.titre, gravite: regle.gravite, mitre: regle.mitre, quoi: regle.quoi, cle, champCle: regle.cle, spl: regle.spl, champs: nettoyer(l, r.cols), n: ids.length, premier, dernier, ids });
      }
    }
    return (this.cacheAlertes = out.sort((a, b) => b.dernier - a.dernier));
  }
  vueAlerte({ ids, ...a }) {
    const s = this.etat.alertes[a.id] ?? {}; const v = { ...a, statut: s.statut ?? 'nouvelle', note: s.note ?? '', verdict: s.verdict ?? null };
    if (s.verdict) { const l = this.juger(ids); const mal = !!scenario(l); v.correction = { juste: s.juste, malveillante: mal, dossier: mal ? l : null, texte: mal ? `Activité malveillante, liée au dossier « ${scenario(l).titre} ».` : EXPLICATIONS[l] ?? 'Activité ordinaire : rien de malveillant derrière ce déclenchement.' }; }
    return v;
  }
  alertes() { return this.toutesAlertes().map((a) => this.vueAlerte(a)); }
  trouver(id) { return this.toutesAlertes().find((a) => a.id === id) ?? refus('Alerte introuvable.'); }
  preuvesAlerte(id) { return this.trouver(id).ids.slice(-200).reverse().map((i) => nettoyer(this.ev[i])); }
  traiterAlerte(id, { verdict, note, statut }) {
    const a = this.trouver(id); const s = (this.etat.alertes[id] ??= {});
    if (note !== undefined) s.note = texte(note);
    if (statut !== undefined) { if (!['nouvelle', 'en cours', 'close'].includes(statut)) refus('Statut inconnu.'); s.statut = statut; }
    if (verdict !== undefined) {
      if (!['vrai', 'faux'].includes(verdict)) refus('Verdict inconnu.'); if (s.verdict) refus('Le verdict est déjà rendu.');
      s.verdict = verdict; s.juste = !!scenario(this.juger(a.ids)) === (verdict === 'vrai'); s.statut = 'close';
    }
    this.sauver(); return this.vueAlerte(a);
  }

  // ---------- réponse ----------
  utiles() { return SCENARIOS.flatMap((s) => s.mesures(this.c).flat()); }
  agir({ type, cible }) {
    const d = Object.hasOwn(ACTIONS, type) ? ACTIONS[type] : refus('Mesure inconnue.'); cible = texte(cible, 200).trim(); if (!cible) refus('Indique une cible.');
    if (d.cible === 'ip' && !(/^(\d{1,3}\.){3}\d{1,3}$/.test(cible) && cible.split('.').every((n) => n < 256))) refus('Ce n\'est pas une adresse IP valide.');
    if (d.cible === 'hote') cible = (HOTES.find((h) => norme(h.nom) === norme(cible) || h.ip === cible) ?? refus('Machine inconnue. Son nom est dans l\'onglet Réseau.')).nom;
    if (d.cible === 'compte') { cible = cible.toLowerCase(); if (!UTILISATEURS.some((u) => u.login === cible) && !COMPTES_SERVICE.includes(cible) && cible !== this.c.ad.porte) refus('Compte inconnu de l\'annuaire.'); }
    if (d.cible === 'domaine') { cible = cible.toLowerCase(); if (!/^([a-z0-9-]+\.)+[a-z]{2,}$/.test(cible)) refus('Ce n\'est pas un domaine valide.'); }
    if (this.actif(type, cible)) refus('Cette mesure est déjà active.');
    const utile = this.utiles().some((m) => m.type === type && norme(m.cible) === norme(cible)); let impact = utile ? null : this.impact(type, cible);
    if (type === 'isolate_host' && hote(cible).critique) impact = this.impact(type, cible);
    if (impact) this.etat.penalites += 5;
    const a = { id: Date.now().toString(36) + randomInt(1000), type, cible, t: Date.now() / 1000, impact, leve: null }; this.etat.actions.unshift(a); this.sauver();
    const lot = [[evenement(a.t, 'soar', 'SOAR01', { action: type, target: cible, user: 'analyste' }), null]];
    if (impact) lot.push([evenement(a.t + 0.5, 'ticket', 'SUPPORT', { subject: impact, priority: 'haute', action: 'opened' }), null]);
    this.emettre(lot); return a;
  }
  impact(type, cible) {
    if (type === 'isolate_host') return hote(cible).critique ? `${cible} est injoignable : ${minus(hote(cible).role)} à l'arrêt.` : `${cible} est coupée sans preuve contre elle. Son utilisateur ne peut plus travailler.`;
    if (type === 'disable_user' || type === 'reset_user') return COMPTES_SERVICE.includes(cible) ? `Les tâches qui utilisent ${cible} échouent.` : `${cible} ne peut plus se connecter et appelle le support.`;
    if (type === 'block_ip') { const h = parIp(cible); if (h) return `Tu as bloqué une machine interne : ${h.nom}, ${minus(h.role)}.`; return this.ev.some((e) => e.dest_ip === cible || e.src_ip === cible) ? `Des échanges légitimes avec ${cible} sont coupés.` : null; }
    if (type === 'block_domain') return this.ev.some((e) => e.domain === cible) ? `Le site ${cible}, utilisé pour le travail, est inaccessible.` : null;
    return null;
  }
  lever(id) { const a = this.etat.actions.find((x) => x.id === id && !x.leve) ?? refus('Mesure introuvable ou déjà levée.'); a.leve = Date.now() / 1000; this.sauver(); this.emettre([[evenement(a.leve, 'soar', 'SOAR01', { action: `undo_${a.type}`, target: a.cible, user: 'analyste' }), null]]); return a; }

  // ---------- réseau ----------
  reseau({ de, a }) {
    const ev = this.fenetre(de, a).filter((e) => e.src_ip && e.dest_ip), m = new Map(); const nom = (ip) => parIp(ip)?.nom ?? ip;
    for (const e of ev) {
      const k = `${e.src_ip}|${e.dest_ip}|${e.dest_port ?? ''}`; let f = m.get(k); if (!f) m.set(k, (f = { src: nom(e.src_ip), src_ip: e.src_ip, dest: nom(e.dest_ip), dest_ip: e.dest_ip, port: e.dest_port ?? null, n: 0, octets: 0, bloques: 0, t: [] }));
      f.n++; f.octets += (e.bytes_out ?? 0) + (e.bytes_in ?? 0); if (e.action === 'blocked') f.bloques++; f.t.push(e._time);
    }
    const flux = [...m.values()].map(({ t, ...f }) => { const d = t.slice(1).map((x, i) => t[i] - x).sort((x, y) => x - y); return { ...f, dernier: t[0], intervalle: d.length > 4 ? Math.round(d[d.length >> 1]) : null }; }).sort((x, y) => y.n - x.n);
    return { hotes: HOTES.map((h) => ({ ...h, isole: this.actif('isolate_host', h.nom) })), flux: flux.slice(0, 600), total: flux.length };
  }

  // ---------- dossiers ----------
  d(id) { scenario(id) ?? refus('Dossier inconnu.'); return (this.etat.dossiers[id] ??= { rep: {}, preuves: [], notes: '', retiens: '', clos: null }); }
  points(r) { return r?.ok ? Math.max(2, 10 - 3 * (r.indices ?? 0) - (r.essais ?? 0)) : 0; }
  confinement(s) { return s.mesures(this.c).map((alt) => alt.some((m) => this.actif(m.type, m.cible))); }
  vueDossier(s) {
    const d = this.d(s.id); const v = { id: s.id, titre: s.titre, difficulte: { Easy: 'facile', Medium: 'moyen', Hard: 'difficile' }[s.difficulte], contexte: s.contexte, notes: d.notes, retiens: d.retiens, preuves: d.preuves, clos: d.clos, pcap: s.id === 'c2', points: 0, max: s.questions(this.c).length * 10 + 20 };
    v.questions = s.questions(this.c).map((q) => { const r = d.rep[q.id] ?? {}; v.points += this.points(r); return { id: q.id, q: q.q, ok: !!r.ok, valeur: r.ok ? r.valeur : null, essais: r.essais ?? 0, indices: q.indices.slice(0, r.indices ?? 0), restants: q.indices.length - (r.indices ?? 0), requete: r.ok ? q.requete ?? null : null, points: this.points(r) }; });
    if (d.clos) { v.points += d.clos.points; v.debrief = s.debrief(this.c); v.mesures = s.mesures(this.c).map((alt, i) => ({ fait: d.clos.faites[i], texte: alt.map((m) => `${ACTIONS[m.type].nom.toLowerCase()} : ${m.cible}`).join(', ou ') })); }
    return v;
  }
  dossiers() { return SCENARIOS.map((s) => this.vueDossier(s)); }
  repondre(id, { question, valeur }) {
    const s = scenario(id) ?? refus('Dossier inconnu.'), d = this.d(id), q = s.questions(this.c).find((x) => x.id === question) ?? refus('Question inconnue.'); const v = texte(String(valeur ?? ''), 300).trim(); if (!v) refus('Écris une réponse.');
    const r = (d.rep[q.id] ??= { essais: 0, indices: 0 }); if (r.ok) return { juste: true, dossier: this.vueDossier(s) };
    const n = parseFloat(v.replace(',', '.')); const juste = q.num ? Math.abs(n - q.num[0]) <= q.num[1] : q.rep.some((x) => norme(x) === norme(v));
    if (juste) Object.assign(r, { ok: true, valeur: v }); else r.essais++;
    this.sauver(); return { juste, dossier: this.vueDossier(s) };
  }
  indice(id, { question }) { const s = scenario(id) ?? refus('Dossier inconnu.'), q = s.questions(this.c).find((x) => x.id === question) ?? refus('Question inconnue.'), r = (this.d(id).rep[q.id] ??= { essais: 0, indices: 0 }); if (!r.ok && r.indices < q.indices.length) r.indices++; this.sauver(); return this.vueDossier(s); }
  annoter(id, { notes, retiens }) { const d = this.d(id); if (notes !== undefined) d.notes = texte(notes, 20000); if (retiens !== undefined) d.retiens = texte(retiens, 5000); this.sauver(); return { ok: true }; }
  preuve(id, { ligne, retirer }) { const d = this.d(id); if (Number.isInteger(retirer)) d.preuves.splice(retirer, 1); else { const l = texte(ligne, 1200); if (d.preuves.length >= 50) refus('50 preuves au plus par dossier.'); if (!d.preuves.includes(l)) d.preuves.push(l); } this.sauver(); return this.vueDossier(scenario(id)); }
  clore(id) {
    const s = scenario(id) ?? refus('Dossier inconnu.'), d = this.d(id); if (d.clos) refus('Ce dossier est déjà clos.'); const qs = s.questions(this.c), reste = qs.filter((q) => !d.rep[q.id]?.ok).length; if (reste) refus(`Il reste ${reste} question${reste > 1 ? 's' : ''} sans réponse.`);
    const faites = this.confinement(s); d.clos = { t: Date.now() / 1000, faites, points: Math.round((20 * faites.filter(Boolean).length) / faites.length) }; this.sauver(); return this.vueDossier(s);
  }
  rapport(id) {
    const s = scenario(id) ?? refus('Dossier inconnu.'), d = this.d(id), jour = new Date().toLocaleDateString('sv-SE'); const cel = (x) => String(x).replace(/\|/g, '\\|').replace(/\n/g, ' '); const bloc = (x, l = '') => `\`\`\`${l}\n${x.replace(/```/g, "'''")}\n\`\`\``;
    const qs = s.questions(this.c).map((q) => ({ ...q, r: d.rep[q.id] })), ok = qs.filter((q) => q.r?.ok);
    const mes = this.etat.actions.filter((a) => !a.leve && s.mesures(this.c).flat().some((m) => m.type === a.type && norme(m.cible) === norme(a.cible)));
    return `---
title: "SOC Lab — ${s.titre}"
date: ${jour}
platform: SOC Lab (environnement simulé personnel)
category: ${s.categorie}
difficulty: ${s.difficulte}
tools: [SOC Lab]
tactics: [${s.tactiques.join(', ')}]
summary: ""
status: draft
---

## Contexte

${s.contexte}

Entreprise fictive : ${ENTREPRISE}. Toutes les données de ce compte rendu sont simulées.

## Objectif

${qs.map((q) => `- ${q.q}`).join('\n')}

## Investigation

${d.notes.trim() || '<!-- À rédiger : hypothèse, requête, observation, décision. -->'}
${ok.map((q) => `\n### ${q.q}\n\nRéponse : \`${q.r.valeur}\`${q.requete ? `\n\nRequête de référence :\n\n${bloc(q.requete, 'spl')}` : ''}`).join('\n')}
${d.preuves.length ? `\n### Preuves conservées\n\n${bloc(d.preuves.join('\n'))}\n` : ''}
## Findings / IOCs

| Type | Valeur | Contexte |
|------|--------|----------|
${ok.filter((q) => q.ioc).map((q) => `| ${q.ioc} | \`${cel(q.r.valeur)}\` | ${cel(q.q)} |`).join('\n') || '| | | |'}

## Mesures prises

${mes.map((a) => `- ${ACTIONS[a.type].nom} : \`${a.cible}\``).join('\n') || '- Aucune mesure active liée à ce dossier.'}

## Outils & techniques

- SOC Lab : recherche de type SPL, tri d'alertes, réponse simulée

## Ce que j'en retiens

${d.retiens.trim() || '<!-- À rédiger avec tes mots. -->'}
`;
  }

  // ---------- détection ----------
  regles() { return { livrees: REGLES, miennes: this.etat.regles, defis: DEFIS_DETECTION.map(({ id, titre, but, indice }) => ({ id, titre, but, indice, fait: !!this.etat.defis[id] })) }; }
  testerRegle({ spl, cle, defi }) {
    const r = executer(texte(spl), this.fenetre()); const v = r.rows.map((l) => { const ids = sources(l), l0 = this.juger(ids); return { ids, mal: !!scenario(l0) }; }); const mal = v.filter((x) => x.mal).length;
    const o = { total: v.length, malveillants: mal, legitimes: v.length - mal, apercu: r.rows.slice(0, 8).map((l) => nettoyer(l, r.cols)), colonnes: r.cols, cleAbsente: !!cle && r.rows.length > 0 && r.rows.every((l) => l[cle] == null) };
    if (defi) {
      const d = DEFIS_DETECTION.find((x) => x.id === defi) ?? refus('Exercice inconnu.'); const touche = v.some((x) => x.mal && x.ids.some((i) => this.verite[i] === d.scn && d.cible(this.ev[i]))); const precis = indicateurs(this.c).find((i) => spl.toLowerCase().includes(i.toLowerCase()));
      o.defi = precis ? { ok: false, texte: `La règle cite « ${precis} ». Elle ne verrait pas la prochaine attaque : décris le comportement, pas l'attaquant.` } : !touche ? { ok: false, texte: 'La règle ne voit pas encore l\'activité visée.' } : o.legitimes ? { ok: false, texte: `L'attaque est vue, mais ${o.legitimes} résultat${o.legitimes > 1 ? 's' : ''} légitime${o.legitimes > 1 ? 's' : ''} aussi. Resserre la condition.` } : { ok: true, texte: 'Réussi : l\'attaque est vue, sans faux positif.' };
      if (o.defi.ok) { this.etat.defis[defi] = true; this.sauver(); }
    }
    return o;
  }
  creerRegle({ titre, spl, cle, gravite, mitre }) {
    executer(texte(spl), this.fenetre()); if (this.etat.regles.length >= 30) refus('30 règles personnelles au plus.'); titre = texte(titre, 120).trim() || refus('Donne un nom à la règle.'); if (!['critique', 'haute', 'moyenne', 'basse'].includes(gravite)) refus('Gravité inconnue.');
    const r = { id: `p-${Date.now().toString(36)}`, titre, spl, cle: texte(cle, 60).trim() || 'host', gravite, mitre: texte(mitre ?? '', 20), quoi: 'Règle personnelle.' }; this.etat.regles.push(r); this.cacheAlertes = null; this.sauver(); return r;
  }
  supprimerRegle(id) { this.etat.regles = this.etat.regles.filter((r) => r.id !== id); this.cacheAlertes = null; this.sauver(); return { ok: true }; }

  // ---------- exercices ----------
  exercices() { return EXERCICES.map(({ id, type, titre, but, depart }) => ({ id, type, titre, but, depart, code: this.etat.code[id] ?? depart, fait: !!this.etat.exercices[id] })); }
  valider({ id, valeur }) {
    const x = EXERCICES.find((e) => e.id === id) ?? refus('Exercice inconnu.'); if (!x.rep(this.c).some((r) => norme(r) === norme(valeur ?? ''))) return { juste: false, texte: 'Ce n\'est pas la bonne valeur.' };
    const p = x.verif?.(this.c, this.actif); if (p) return { juste: false, texte: p }; this.etat.exercices[id] = true; this.sauver(); return { juste: true, texte: 'Exercice réussi.' };
  }
  garderCode({ id, code }) { if (!EXERCICES.some((e) => e.id === id) && id !== 'libre') refus('Exercice inconnu.'); this.etat.code[id] = texte(code, 50000); this.sauver(); return { ok: true }; }
  journal(nom) { const f = { 'auth.log': 'linux:auth', 'access.log': 'web', 'dns.log': 'dns', 'firewall.log': 'firewall' }[nom] ?? refus('Fichier inconnu.'); return this.ev.filter((e) => e.sourcetype === f).map((e) => e._raw).join('\n') + '\n'; }

  score() {
    let p = 0; for (const s of SCENARIOS) p += this.vueDossier(s).points; for (const a of Object.values(this.etat.alertes)) if (a.verdict) p += a.juste ? 3 : -3;
    p += 10 * Object.keys(this.etat.exercices).length + 15 * Object.keys(this.etat.defis).length; return Math.max(0, p - this.etat.penalites);
  }
  resume() {
    return { entreprise: ENTREPRISE, fin: this.etat.fin, maintenant: Date.now() / 1000, bande: this.bande(), evenements: this.ev.length, alertes: this.alertes().map(({ champs, ...a }) => a), actions: this.etat.actions, catalogue: ACTIONS, score: this.score(), penalites: this.etat.penalites,
      hotes: HOTES, comptes: [...UTILISATEURS, ...COMPTES_SERVICE.map((login) => ({ login, nom: 'Compte technique' }))], contexte: notesContexte(this.c), dossiers: this.dossiers().map(({ id, titre, difficulte, contexte, clos, points, max, questions }) => ({ id, titre, difficulte, contexte, clos: !!clos, points, max, faits: questions.filter((q) => q.ok).length, total: questions.length })) };
  }
}
