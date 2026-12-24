// Petit moteur de recherche inspiré du SPL de Splunk.
// Chaque ligne garde ses événements d'origine (_src) pour pouvoir remonter d'un résultat aux preuves.
import vm from 'node:vm';

export class ErreurSpl extends Error {}
const err = (m) => { throw new ErreurSpl(m); };

function decouper(q) {
  const out = []; let cur = '', guill = false;
  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    if (c === '\\' && guill) { cur += c + (q[++i] ?? ''); continue; }
    if (c === '"') guill = !guill;
    if (c === '|' && !guill) { out.push(cur.trim()); cur = ''; } else cur += c;
  }
  if (guill) err('Un guillemet n\'est pas refermé.');
  out.push(cur.trim());
  return out;
}
const denuder = (s) => (s?.length > 1 && s[0] === '"' && s.at(-1) === '"' ? s.slice(1, -1).replace(/\\(["\\])/g, '$1') : s);
const echap = (s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
const joker = (s, entier = true) => {
  const r = echap(s).replace(/\*+/g, '[^]*');
  return new RegExp(entier ? `^${r}$` : r, 'i');
};
const num = (v) => (v === '' || v == null || Array.isArray(v) ? NaN : Number(v));
const liste = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);

// ---------- recherche ----------
function jetonsRecherche(s) {
  const re = /\s*(?:(\()|(\))|([\w.:]+)\s*(!=|>=|<=|=|>|<)\s*("(?:\\.|[^"\\])*"|[^\s()]+)|([\w.]+)\s+IN\s*\(([^)]*)\)|("(?:\\.|[^"\\])*"|[^\s()]+))/iy;
  const out = []; let pos = 0;
  while (pos < s.length) {
    if (!s.slice(pos).trim()) break;
    re.lastIndex = pos;
    const m = re.exec(s);
    if (!m) err(`Je ne comprends pas : « ${s.slice(pos).trim()} ».`);
    pos = re.lastIndex;
    if (m[1]) out.push({ t: '(' });
    else if (m[2]) out.push({ t: ')' });
    else if (m[3]) out.push({ t: 'cmp', champ: m[3], op: m[4], val: denuder(m[5]) });
    else if (m[6]) out.push({ t: 'in', champ: m[6], vals: m[7].split(',').map((x) => denuder(x.trim())).filter(Boolean) });
    else if (/^(AND|OR|NOT)$/.test(m[8])) out.push({ t: m[8] });
    else out.push({ t: 'mot', val: denuder(m[8]) });
  }
  return out;
}
function compilerRecherche(s) {
  const j = jetonsRecherche(s); let i = 0;
  if (!j.length) return () => true;
  // Comme dans Splunk, OR est prioritaire sur AND dans la commande search.
  const et = () => {
    const parts = [ou()];
    while (i < j.length && j[i].t !== ')') { if (j[i].t === 'AND') i++; parts.push(ou()); }
    return parts.length === 1 ? parts[0] : (r) => parts.every((p) => p(r));
  };
  const ou = () => {
    const parts = [non()];
    while (j[i]?.t === 'OR') { i++; parts.push(non()); }
    return parts.length === 1 ? parts[0] : (r) => parts.some((p) => p(r));
  };
  const non = () => { if (j[i]?.t === 'NOT') { i++; const p = non(); return (r) => !p(r); } return base(); };
  const base = () => {
    const k = j[i++];
    if (!k || k.t === ')' || k.t === 'AND' || k.t === 'OR') err('Il manque une condition dans la recherche.');
    if (k.t === '(') { const p = et(); if (j[i++]?.t !== ')') err('Il manque une parenthèse fermante.'); return p; }
    if (k.t === 'mot') { if (k.val === '*') return () => true; const re = joker(k.val, false); return (r) => re.test(r._raw ?? ''); }
    if (k.t === 'in') { const res = k.vals.map((v) => joker(v)); return (r) => liste(r[k.champ]).some((v) => res.some((re) => re.test(String(v)))); }
    if (k.champ === 'index') return () => true;
    if (k.op === '=' || k.op === '!=') {
      const re = joker(k.val), pos = k.op === '=';
      return (r) => { const v = liste(r[k.champ]); return v.length > 0 && v.some((x) => re.test(String(x))) === pos; };
    }
    const n = Number(k.val); if (Number.isNaN(n)) err(`« ${k.champ} ${k.op} » attend un nombre.`);
    return (r) => comparer(num(r[k.champ]), k.op, n);
  };
  const f = et();
  if (i < j.length) err('Il y a une parenthèse fermante en trop.');
  return f;
}
const comparer = (a, op, b) => op === '>' ? a > b : op === '<' ? a < b : op === '>=' ? a >= b : op === '<=' ? a <= b : op === '!=' ? a !== b : a === b;

// ---------- expressions (eval, where) ----------
const deux = (n) => String(n).padStart(2, '0');
export function strftime(t, f) {
  const d = new Date(t * 1000);
  const m = { Y: d.getFullYear(), m: deux(d.getMonth() + 1), d: deux(d.getDate()), H: deux(d.getHours()), M: deux(d.getMinutes()), S: deux(d.getSeconds()) };
  return f.replace(/%([YmdHMS])/g, (_, k) => m[k]).replace('%F', `${m.Y}-${m.m}-${m.d}`).replace('%T', `${m.H}:${m.M}:${m.S}`);
}
const ipNum = (ip) => String(ip).split('.').reduce((a, b) => a * 256 + Number(b), 0);
const vrai = (v) => v === true || (typeof v === 'number' && v !== 0) || (typeof v === 'string' && v !== '');
const FONCTIONS = {
  len: (s) => String(s ?? '').length, lower: (s) => String(s ?? '').toLowerCase(), upper: (s) => String(s ?? '').toUpperCase(),
  round: (x, n = 0) => Number(num(x).toFixed(n)), abs: (x) => Math.abs(num(x)), floor: (x) => Math.floor(num(x)), ceil: (x) => Math.ceil(num(x)),
  tonumber: (x) => num(x), tostring: (x) => String(x ?? ''), isnull: (x) => x == null, isnotnull: (x) => x != null,
  coalesce: (...a) => a.find((x) => x != null), like: (s, p) => new RegExp(`^${echap(String(p)).replace(/%/g, '[^]*').replace(/_/g, '.')}$`, 'i').test(String(s ?? '')),
  match: (s, r) => new RegExp(r).test(String(s ?? '')), replace: (s, r, p) => String(s ?? '').replace(new RegExp(r, 'g'), String(p).replace(/\\(\d)/g, '$$$1')),
  substr: (s, d, n) => String(s ?? '').substr(d > 0 ? d - 1 : d, n), split: (s, d) => String(s ?? '').split(d),
  mvcount: (v) => liste(v).length, mvindex: (v, i) => liste(v).at(i), if: (c, a, b) => (vrai(c) ? a : b),
  case: (...a) => { for (let i = 0; i < a.length; i += 2) if (vrai(a[i])) return a[i + 1]; return undefined; },
  strftime, cidrmatch: (c, ip) => { const [r, b] = String(c).split('/'); const t = 2 ** (32 - Number(b)); return Math.floor(ipNum(r) / t) === Math.floor(ipNum(ip) / t); },
  true: () => true, false: () => false,
};
function compilerExpr(s) {
  const re = /\s*("(?:\\.|[^"\\])*"|\d+(?:\.\d+)?|[A-Za-z_]\w*|==|!=|>=|<=|[-+*/%.(),=<>])/y;
  const j = []; let pos = 0;
  while (pos < s.length) { if (!s.slice(pos).trim()) break; re.lastIndex = pos; const m = re.exec(s); if (!m) err(`Expression incorrecte près de « ${s.slice(pos).trim()} ».`); j.push(m[1]); pos = re.lastIndex; }
  let i = 0;
  const mot = (k) => j[i]?.toUpperCase() === k;
  const ou = () => { let a = et(); while (mot('OR')) { i++; const g = a, d = et(); a = (r) => vrai(g(r)) || vrai(d(r)); } return a; };
  const et = () => { let a = non(); while (mot('AND')) { i++; const g = a, d = non(); a = (r) => vrai(g(r)) && vrai(d(r)); } return a; };
  const non = () => { if (mot('NOT')) { i++; const a = non(); return (r) => !vrai(a(r)); } return cmp(); };
  const cmp = () => {
    const g = somme(); let op = j[i];
    if (mot('LIKE')) { i++; const d = somme(); return (r) => FONCTIONS.like(g(r), d(r)); }
    if (!['=', '==', '!=', '>', '<', '>=', '<='].includes(op)) return g;
    i++; if (op === '==') op = '='; const d = somme();
    return (r) => {
      const a = g(r), b = d(r); if (a == null || b == null) return false;
      const x = num(a), y = num(b);
      return Number.isNaN(x) || Number.isNaN(y) ? comparer(String(a), op, String(b)) : comparer(x, op, y);
    };
  };
  const somme = () => { let a = produit(); while (['+', '-', '.'].includes(j[i])) { const op = j[i++], g = a, d = produit(); a = (r) => { const x = g(r), y = d(r); return op === '.' ? `${x ?? ''}${y ?? ''}` : op === '-' ? num(x) - num(y) : Number.isNaN(num(x) + num(y)) ? `${x ?? ''}${y ?? ''}` : num(x) + num(y); }; } return a; };
  const produit = () => { let a = base(); while (['*', '/', '%'].includes(j[i])) { const op = j[i++], g = a, d = base(); a = (r) => { const x = num(g(r)), y = num(d(r)); return op === '*' ? x * y : op === '/' ? x / y : x % y; }; } return a; };
  const base = () => {
    const k = j[i++]; if (k === undefined) err('Expression incomplète.');
    if (k === '(') { const e = ou(); if (j[i++] !== ')') err('Il manque une parenthèse fermante.'); return e; }
    if (k === '-') { const e = base(); return (r) => -num(e(r)); }
    if (k[0] === '"') { const v = denuder(k); return () => v; }
    if (/^\d/.test(k)) { const v = Number(k); return () => v; }
    if (!/^[A-Za-z_]/.test(k)) err(`« ${k} » n'est pas attendu ici.`);
    if (j[i] === '(') {
      const nom = k.toLowerCase(); if (!Object.hasOwn(FONCTIONS, nom)) err(`Fonction inconnue : ${k}(). Disponibles : ${Object.keys(FONCTIONS).join(', ')}.`);
      const f = FONCTIONS[nom], args = []; i++;
      while (j[i] !== ')') { args.push(ou()); if (j[i] === ',') i++; else if (j[i] !== ')') err('Il manque une parenthèse fermante.'); }
      i++; return (r) => f(...args.map((a) => a(r)));
    }
    return (r) => r[k];
  };
  const e = ou(); if (i < j.length) err(`« ${j[i]} » n'est pas attendu ici.`);
  return e;
}

// ---------- commandes ----------
const src = (r) => r._src ?? (r._id != null ? [r._id] : []);
const champs = (s) => (s.match(/"[^"]*"|[^\s,]+/g) ?? []).map(denuder);
const duree = (s) => { const m = /^(\d+)(s|m|h|d)$/.exec(s ?? ''); if (!m) err('Une durée s\'écrit 30s, 5m, 1h ou 1d.'); return m[1] * { s: 1, m: 60, h: 3600, d: 86400 }[m[2]]; };
const visible = (k) => !k.startsWith('_') || k === '_time' || k === '_raw';
const cmpVal = (a, b) => { const x = num(a), y = num(b); return !Number.isNaN(x) && !Number.isNaN(y) ? x - y : String(a ?? '').localeCompare(String(b ?? ''), 'fr'); };

const AGR = {
  count: (v) => v.length, dc: (v) => new Set(v.map(String)).size, sum: (v) => v.reduce((a, b) => a + num(b), 0),
  avg: (v) => (v.length ? v.reduce((a, b) => a + num(b), 0) / v.length : null),
  min: (v) => (v.length ? v.reduce((a, b) => (cmpVal(a, b) <= 0 ? a : b)) : null), max: (v) => (v.length ? v.reduce((a, b) => (cmpVal(a, b) >= 0 ? a : b)) : null),
  values: (v) => [...new Set(v)].sort(cmpVal), list: (v) => v.slice(0, 100), first: (v) => v[0], last: (v) => v.at(-1),
  earliest: (v) => v.at(-1), latest: (v) => v[0],
  stdev: (v) => { if (v.length < 2) return 0; const m = AGR.avg(v); return Math.sqrt(v.reduce((a, b) => a + (num(b) - m) ** 2, 0) / (v.length - 1)); },
  median: (v) => { const t = v.map(num).sort((a, b) => a - b); return t.length ? (t[(t.length - 1) >> 1] + t[t.length >> 1]) / 2 : null; },
};
function lireAgr(s) {
  const m = /^(.*?)(?:\s+by\s+(.+))?$/is.exec(s.trim()); const par = m[2] ? champs(m[2]) : [];
  const re = /\s*(\w+)(?:\(\s*([\w.]*)\s*\))?(?:\s+as\s+("[^"]+"|[\w.]+))?\s*,?/iy;
  const f = []; let pos = 0; const t = m[1];
  while (pos < t.length) {
    if (!t.slice(pos).trim()) break; re.lastIndex = pos; const k = re.exec(t); if (!k) err(`Statistique incorrecte : « ${t.slice(pos).trim()} ».`);
    pos = re.lastIndex; const nom = k[1].toLowerCase() === 'c' ? 'count' : k[1].toLowerCase();
    if (!Object.hasOwn(AGR, nom)) err(`Statistique inconnue : ${k[1]}. Disponibles : ${Object.keys(AGR).join(', ')}.`);
    if (nom !== 'count' && !k[2]) err(`${nom} attend un champ, par exemple ${nom}(src_ip).`);
    f.push({ nom, champ: k[2], as: denuder(k[3]) ?? (k[2] ? `${nom}(${k[2]})` : nom) });
  }
  if (!f.length) err('Il faut au moins une statistique, par exemple count.');
  return { f, par };
}
function grouper(rows, par) {
  const g = new Map();
  for (const r of rows) {
    if (par.some((p) => r[p] == null)) continue;
    const k = JSON.stringify(par.map((p) => r[p])); let x = g.get(k);
    if (!x) g.set(k, (x = { cles: Object.fromEntries(par.map((p) => [p, r[p]])), rows: [] })); x.rows.push(r);
  }
  return [...g.values()];
}
const agreger = (f, rows) => Object.fromEntries(f.map((x) => [x.as, x.champ ? AGR[x.nom](rows.flatMap((r) => liste(r[x.champ]))) : rows.length]));

const CMD = {
  search: (a) => { const f = compilerRecherche(a); return (e) => { e.rows = e.rows.filter(f); }; },
  where: (a) => { const f = compilerExpr(a); return (e) => { e.rows = e.rows.filter((r) => vrai(f(r))); }; },
  eval: (a) => {
    const parts = []; let cur = '', g = false, p = 0;
    for (const c of a) { if (c === '"') g = !g; if (!g && c === '(') p++; if (!g && c === ')') p--; if (c === ',' && !g && !p) { parts.push(cur); cur = ''; } else cur += c; }
    parts.push(cur);
    const as = parts.map((x) => { const m = /^\s*([A-Za-z]\w*)\s*=(?!=)([^]+)$/.exec(x) ?? err('eval s\'écrit : eval champ=expression.'); return [m[1], compilerExpr(m[2])]; });
    return (e) => { e.rows = e.rows.map((r) => { const n = { ...r }; for (const [k, f] of as) { const v = f(n); if (v === undefined || Number.isNaN(v)) delete n[k]; else n[k] = v; } return n; }); if (e.cols) for (const [k] of as) if (!e.cols.includes(k)) e.cols.push(k); };
  },
  stats: (a) => { const { f, par } = lireAgr(a); return (e) => { e.rows = (par.length ? grouper(e.rows, par) : [{ cles: {}, rows: e.rows }]).map((g) => ({ ...g.cles, ...agreger(f, g.rows), _src: g.rows.flatMap(src) })); e.cols = [...par, ...f.map((x) => x.as)]; }; },
  eventstats: (a) => { const { f, par } = lireAgr(a); return (e) => { const m = new Map(); for (const g of grouper(e.rows, par)) { const v = agreger(f, g.rows); for (const r of g.rows) m.set(r, v); } e.rows = e.rows.map((r) => ({ ...r, ...m.get(r) })); if (e.cols) e.cols.push(...f.map((x) => x.as)); }; },
  timechart: (a) => {
    const m = /^(?:span=(\S+)\s+)?([^]+)$/.exec(a.trim()) ?? err('Exemple : timechart span=10m count by sourcetype.'); const pas = duree(m[1] ?? '30m'); const { f, par } = lireAgr(m[2]);
    return (e) => {
      const g = grouper(e.rows.map((r) => ({ ...r, _src: src(r), _time: Math.floor(r._time / pas) * pas })), ['_time']).sort((x, y) => x.cles._time - y.cles._time);
      const cols = new Set(); e.rows = g.map((x) => { const l = { _time: x.cles._time, _src: x.rows.flatMap(src) }; if (!par.length) Object.assign(l, agreger(f, x.rows)); else for (const s of grouper(x.rows, par)) l[Object.values(s.cles).join(' ')] = agreger(f, s.rows)[f[0].as]; Object.keys(l).forEach((k) => k[0] !== '_' && cols.add(k)); return l; });
      if (par.length) for (const r of e.rows) for (const c of cols) r[c] ??= 0; e.cols = ['_time', ...cols];
    };
  },
  bin: (a) => { const m = /^(?:span=(\S+)\s+)?_time(?:\s+span=(\S+))?$/.exec(a.trim()) ?? err('Exemple : bin _time span=5m.'); const p = duree(m[1] ?? m[2]); return (e) => { e.rows = e.rows.map((r) => ({ ...r, _time: Math.floor(r._time / p) * p })); }; },
  table: (a) => { const c = champs(a); return (e) => { const dispo = e.cols ?? [...new Set(e.rows.flatMap(Object.keys))]; e.cols = [...new Set(c.flatMap((x) => (x.includes('*') ? dispo.filter((k) => visible(k) && joker(x).test(k)) : [x])))]; }; },
  fields: (a) => { const moins = /^\s*-/.test(a); const c = champs(a.replace(/^\s*[-+]/, '')); return (e) => { if (moins) { e.rows = e.rows.map((r) => { const n = { ...r }; c.forEach((x) => delete n[x]); return n; }); if (e.cols) e.cols = e.cols.filter((x) => !c.includes(x)); } else e.cols = c; }; },
  rename: (a) => { const re = /("[^"]+"|[^\s,]+)\s+as\s+("[^"]+"|[^\s,]+)/gi; const p = [...a.matchAll(re)].map((m) => [denuder(m[1]), denuder(m[2])]); if (!p.length) err('Exemple : rename src_ip as source.'); return (e) => { e.rows = e.rows.map((r) => { const n = { ...r }; for (const [x, y] of p) if (x in n) { n[y] = n[x]; delete n[x]; } return n; }); if (e.cols) e.cols = e.cols.map((c) => p.find(([x]) => x === c)?.[1] ?? c); }; },
  sort: (a) => { const t = [...a.replace(/^\s*\d+\s+(?=\S)/, '').matchAll(/([-+]?)\s*("[^"]+"|[^\s,]+)/g)].map((m) => [denuder(m[2]), m[1] === '-' ? -1 : 1]); if (!t.length) err('Exemple : sort -count.'); return (e) => { e.rows = [...e.rows].sort((x, y) => { for (const [c, s] of t) { const d = cmpVal(x[c], y[c]) * s; if (d) return d; } return 0; }); }; },
  head: (a) => (e) => { e.rows = e.rows.slice(0, Number(a) || 10); },
  tail: (a) => (e) => { e.rows = e.rows.slice(-(Number(a) || 10)); },
  reverse: () => (e) => { e.rows = [...e.rows].reverse(); },
  dedup: (a) => { const c = champs(a); if (!c.length) err('Exemple : dedup src_ip.'); return (e) => { const vu = new Set(); e.rows = e.rows.filter((r) => { if (c.some((x) => r[x] == null)) return false; const k = JSON.stringify(c.map((x) => r[x])); return !vu.has(k) && vu.add(k); }); }; },
  rex: (a) => {
    const m = /^(?:field=(\S+)\s+)?("(?:\\.|[^"\\])*")$/.exec(a.trim()) ?? err('Exemple : rex field=uri "id=(?<valeur>\\d+)".'); let re;
    try { re = new RegExp(m[2].slice(1, -1).replace(/\\"/g, '"').replace(/\(\?P</g, '(?<')); } catch { err('Cette expression régulière est incorrecte.'); }
    return (e) => { e.rows = e.rows.map((r) => { const k = re.exec(String(r[m[1] ?? '_raw'] ?? '')); return k?.groups ? { ...r, ...k.groups } : r; }); };
  },
  delta: (a) => { const m = /^(\w+)(?:\s+as\s+(\w+))?$/i.exec(a.trim()) ?? err('Exemple : delta _time as ecart.'); return (e) => { const n = m[2] ?? `delta(${m[1]})`; let p; e.rows = e.rows.map((r) => { const v = num(r[m[1]]); const o = p === undefined ? r : { ...r, [n]: Math.round((v - p) * 1000) / 1000 }; p = v; return o; }); if (e.cols) e.cols.push(n); }; },
  top: (a) => classement(a, -1), rare: (a) => classement(a, 1),
};
function classement(a, sens) {
  const m = /^(?:limit=(\d+)\s+)?([^]+)$/.exec(a.trim()) ?? err('Exemple : top src_ip.'); const c = champs(m[2]);
  return (e) => { const n = e.rows.length; e.rows = grouper(e.rows, c).sort((x, y) => sens * (x.rows.length - y.rows.length)).slice(0, Number(m[1]) || 10).map((g) => ({ ...g.cles, count: g.rows.length, percent: Math.round((g.rows.length / n) * 1000) / 10, _src: g.rows.flatMap(src) })); e.cols = [...c, 'count', 'percent']; };
}

export function compiler(q) {
  if (typeof q !== 'string' || q.length > 4000) err('Recherche trop longue.');
  let parts = decouper(q); const etapes = [];
  if (parts[0]) { const m = /^search\s+([^]*)$/i.exec(parts[0]); etapes.push(CMD.search(m ? m[1] : parts[0])); }
  for (const p of parts.slice(1)) {
    if (!p) err('Il y a une étape vide entre deux barres « | ».');
    const [, nom, reste] = /^(\w+)\s*([^]*)$/.exec(p) ?? err(`Commande incorrecte : « ${p} ».`);
    const n = nom.toLowerCase() === 'bucket' ? 'bin' : nom.toLowerCase();
    if (!Object.hasOwn(CMD, n)) err(`Commande inconnue : ${nom}. Disponibles : ${Object.keys(CMD).join(', ')}.`);
    etapes.push(CMD[n](reste));
  }
  return etapes;
}
// events doit être trié du plus récent au plus ancien, comme dans Splunk.
// vm impose une limite de temps : une expression régulière explosive ne bloque pas le serveur.
const lancer = new vm.Script('globalThis.__spl()');
export function executer(q, events) {
  const etapes = compiler(q); const e = { rows: events, cols: null };
  globalThis.__spl = () => { for (const f of etapes) f(e); };
  try { lancer.runInThisContext({ timeout: 3000 }); } catch (x) {
    if (x.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') err('Recherche arrêtée après 3 secondes. Simplifie l\'expression régulière ou réduis la période.');
    throw x;
  } finally { delete globalThis.__spl; }
  return e;
}
export const sources = src;
export const nettoyer = (r, cols) => Object.fromEntries((cols ?? Object.keys(r).filter(visible)).map((k) => [k, r[k] ?? null]));
