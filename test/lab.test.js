import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Lab } from '../server/lab.js';
import { SCENARIOS } from '../server/scenarios.js';
import { executer } from '../server/spl.js';
import { creerServeur } from '../server/index.js';

const neuf = (g) => { const l = new Lab(fs.mkdtempSync(path.join(os.tmpdir(), 'soc-'))); if (g) l.nouvelle(g); return l; };
const GRAINES = [1, 2, 3, 7, 42, 99, 1234, 987654, 20261224, 2147483000];

test('chaque question a une réponse que sa requête de référence fait apparaître', () => {
  for (const g of GRAINES) { const l = neuf(g);
    for (const s of SCENARIOS) for (const q of s.questions(l.c)) {
      if (!q.requete) continue; const r = l.rechercher({ q: q.requete }); const t = JSON.stringify(r.lignes);
      if (s.id === 'c2' && q.id === 'pas') { assert.ok(Math.abs(r.lignes[0].ecart - q.num[0]) <= q.num[1], `${g} ${t}`); continue; }
      const cible = q.id === 'hote' && s.id !== 'c2' ? l.reseau({}).hotes.find((h) => h.nom === q.rep[0]).ip : q.rep[0];
      assert.ok(r.total > 0 && t.includes(cible), `graine ${g}, ${s.id}/${q.id} : ${cible} absent de ${t.slice(0, 300)}`);
      if (/^\d+$/.test(cible)) assert.equal(String(Object.values(r.lignes[0])[0]), cible);
    } }
});
test('les réponses restent justes après une heure de direct et avec les mesures', () => {
  const l = neuf(5); for (const s of SCENARIOS) for (const [m] of s.mesures(l.c)) if (!l.actif(m.type, m.cible)) l.agir(m);
  for (let i = 1; i < 1200; i++) l.battre(Date.now() / 1000 + i * 3);
  const n = (q) => Object.values(l.rechercher({ q }).lignes[0])[0]; const q = (s, i) => SCENARIOS.find((x) => x.id === s).questions(l.c).find((x) => x.id === i);
  for (const [s, i] of [['ssh', 'n'], ['phish', 'n'], ['dns', 'n']]) assert.equal(String(n(q(s, i).requete)), q(s, i).rep[0]);
  assert.equal(l.rechercher({ q: 'sourcetype=web user_agent="sqlmap*"' }).total, 140);
});
test('les alertes mélangent attaques et activités légitimes, sans révéler la vérité', () => {
  for (const g of GRAINES) { const l = neuf(g); const a = l.toutesAlertes(); const mal = a.filter((x) => SCENARIOS.some((s) => s.id === l.juger(x.ids))).length;
    assert.ok(mal >= 8 && a.length - mal >= 6 && a.length < 30, `${g}: ${mal}/${a.length}`); assert.ok(!a.some((x) => l.juger(x.ids) === 'bruit'), 'aucune alerte sur le bruit de fond');
    const v = JSON.stringify([l.resume(), l.dossiers(), l.alertes()]); assert.ok(!/fp:|verite|"rep"|debrief/.test(v)); }
  const l = neuf(3); assert.equal(l.rechercher({ q: '_s=ssh OR verite=*' }).total, 0);
});
test('une mesure arrête réellement l\'attaque en direct', () => {
  const l = neuf(8), k = l.c.c2; const t0 = Date.now() / 1000; const compte = (action) => l.ev.filter((e) => e.domain === k.domaine && e._time > t0 && e.action === action).length;
  for (let i = 1; i <= 100; i++) l.battre(t0 + i * 3); assert.ok(compte('allowed') >= 3); const avant = compte('allowed');
  l.agir({ type: 'block_domain', cible: k.domaine }); for (let i = 101; i <= 200; i++) l.battre(t0 + i * 3); assert.equal(compte('allowed'), avant); assert.ok(compte('blocked') >= 3); const b = compte('blocked');
  l.agir({ type: 'isolate_host', cible: k.victime.poste }); for (let i = 201; i <= 300; i++) l.battre(t0 + i * 3); assert.equal(compte('blocked'), b);
  l.lever(l.etat.actions[0].id); for (let i = 301; i <= 400; i++) l.battre(t0 + i * 3); assert.ok(compte('blocked') > b, 'lever la mesure relance');
});
test('une mauvaise mesure a un coût, une bonne n\'en a pas', () => {
  const l = neuf(4); assert.ok(l.agir({ type: 'isolate_host', cible: 'DC01' }).impact); assert.ok(l.agir({ type: 'block_ip', cible: '10.10.1.50' }).impact); assert.equal(l.agir({ type: 'block_ip', cible: l.c.ssh.ip }).impact, null);
  assert.throws(() => l.agir({ type: 'block_ip', cible: '999.1.1.1' })); assert.throws(() => l.agir({ type: 'constructor', cible: 'x' }));
});
test('parcours complet d\'un dossier : indices, erreurs, clôture, rapport, reprise après redémarrage', () => {
  const l = neuf(6), s = SCENARIOS[0]; assert.throws(() => l.clore('ssh')); l.indice('ssh', { question: 'ip' }); assert.equal(l.repondre('ssh', { question: 'ip', valeur: '1.2.3.4' }).juste, false);
  for (const q of s.questions(l.c)) assert.ok(l.repondre('ssh', { question: q.id, valeur: ` ${q.rep[0].toUpperCase()} ` }).juste); for (const [m] of s.mesures(l.c)) l.agir(m);
  l.annoter('ssh', { notes: 'Mon raisonnement', retiens: 'Ma leçon' }); const d = l.clore('ssh'); assert.equal(d.points, 6 + 40 + 20); assert.ok(d.debrief); const r = l.rapport('ssh'); assert.match(r, /Mon raisonnement[^]*Ma leçon/); assert.match(r, new RegExp(l.c.ssh.ip.replaceAll('.', '\\.'), 'i'));
  l.battre(); const m = new Lab(l.dossier); assert.equal(m.score(), l.score()); assert.equal(m.ev.length, l.ev.length); assert.deepEqual(m.ev[500], l.ev[500]);
});
test('défis de détection : solutions acceptées, règles collées à l\'attaquant refusées', () => {
  for (const g of GRAINES) { const l = neuf(g); const t = (defi, spl) => l.testerRegle({ defi, spl }).defi;
    for (const [d, q] of [['d-balise', 'sourcetype=proxy | stats count by src_ip url | where count>150'], ['d-cron', 'app=sudo command="*/etc/cron*"'], ['d-psenc', 'process=powershell.exe cmdline="*-enc*" parent_process=WINWORD.EXE'], ['d-journal', 'EventCode=1102']]) assert.ok(t(d, q).ok, `${g} ${d} ${t(d, q).texte}`);
    assert.equal(t('d-balise', `domain=${l.c.c2.domaine}`).ok, false); assert.equal(t('d-balise', 'sourcetype=proxy | stats count by src_ip url | where count>50').ok, false); assert.equal(t('d-psenc', 'cmdline="*-enc*"').ok, false); }
});
test('moteur de recherche', () => {
  const ev = [{ _id: 0, _time: 100, a: 'x', n: 5, _raw: 'a b' }, { _id: 1, _time: 40, a: 'y', n: 10, _raw: 'c "d"' }, { _id: 2, _time: 10, a: 'x', n: 7, _raw: 'e' }]; const n = (q) => executer(q, ev).rows;
  assert.equal(n('a=x n>5').length, 1); assert.equal(n('a=y OR n=5 n<8').length, 1); assert.equal(n('NOT a=x').length, 1); assert.equal(n('a IN (x, y)').length, 3); assert.equal(n('* | stats sum(n) as s by a | sort -s')[0].s, 12); assert.equal(n('* | sort _time | delta _time as e | where e>50').length, 1);
  assert.equal(n('* | eval z=if(n>6,"grand","petit") | stats count by z | where z="grand"')[0].count, 2); assert.equal(n('* | timechart span=1m count').length, 2); assert.deepEqual(executer('* | stats count by a', ev).rows[0]._src, [0, 2]);
  assert.equal(n('* | where cidrmatch("10.0.0.0/8","10.2.3.4")').length, 3); for (const q of ['a=x | nope', '(a=x', 'a="x', '* | stats foo(n)', '* | where constructor(1)', '* | rex "("']) assert.throws(() => executer(q, ev), { name: 'Error' }, q);
  assert.throws(() => executer('* | rex field=t "^(a+)+$"', [{ _id: 0, _time: 1, t: 'a'.repeat(40) + '!' }]), /3 secondes/);
});
test('serveur : hôtes et origines étrangers refusés, fichiers hors public inaccessibles', async () => {
  const s = creerServeur(neuf(2)); await new Promise((r) => s.listen(0, '127.0.0.1', r)); const { port } = s.address(); const http = await import('node:http');
  const req = (o, b) => new Promise((r) => { const q = http.request({ port, host: '127.0.0.1', ...o }, (x) => { let t = ''; x.on('data', (d) => (t += d)); x.on('end', () => r([x.statusCode, t])); }); q.end(b); }); const J = { 'content-type': 'application/json' };
  assert.equal((await req({ path: '/api/etat', headers: { host: 'mechant.example' } }))[0], 421); assert.equal((await req({ path: '/..%2fdata/etat.json' }))[0], 404); assert.equal((await req({ path: '/api/etat' }))[0], 200); assert.equal((await req({ path: '/api/c2.pcap' }))[0], 200);
  assert.equal((await req({ path: '/api/campagne', method: 'POST', headers: { ...J, origin: 'http://mechant.example' } }, '{}'))[0], 403); assert.equal((await req({ path: '/api/campagne', method: 'POST', headers: { 'content-type': 'text/plain' } }, '{}'))[0], 415); assert.equal((await req({ path: '/api/recherche', method: 'POST', headers: J }, '{"q":"* | x"}'))[0], 400); assert.equal((await req({ path: '/api/recherche', method: 'POST', headers: J }, 'null'))[0], 200);
  s.close();
});
