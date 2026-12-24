// Python tourne ici, dans un worker du navigateur : ni accès au Mac, ni à Internet.
import { loadPyodide } from '/vendor/pyodide/pyodide.mjs';
const appel = (chemin, corps) => {
  const x = new XMLHttpRequest(); x.open('POST', chemin, false); x.setRequestHeader('Content-Type', 'application/json'); x.send(corps); return x.responseText;
};
self.soc_appel = appel;
const LIB = `
import json as _j, js as _js, sys as _s, types as _t
class ErreurSoc(Exception): pass
def _a(chemin, **c):
    r = _j.loads(_js.soc_appel(chemin, _j.dumps(c)))
    if isinstance(r, dict) and "erreur" in r: raise ErreurSoc(r["erreur"])
    return r
soc = _t.ModuleType("soc")
def rechercher(q, max=20000):
    "Lance une recherche et renvoie une liste de dictionnaires."
    return _a("/api/recherche", q=q, max=max)["lignes"]
def agir(mesure, cible):
    "block_ip, block_domain, isolate_host, clean_host, reset_user, disable_user ou purge_mail."
    r = _a("/api/actions", type=mesure, cible=cible); print("Mesure appliquée :", mesure, cible)
    if r.get("impact"): print("Impact :", r["impact"])
def valider(exercice, valeur):
    r = _a("/api/exercices/valider", id=exercice, valeur=str(valeur)); print(("✔ " if r["juste"] else "✘ ") + r["texte"])
soc.rechercher, soc.agir, soc.valider, soc.ErreurSoc = rechercher, agir, valider, ErreurSoc
_s.modules["soc"] = soc
`;
const pret = loadPyodide({ indexURL: '/vendor/pyodide/' }).then((py) => { py.runPython(LIB); return py; });
pret.then(() => postMessage({ t: 'pret' }), (e) => postMessage({ t: 'fin', erreur: `Python n'a pas pu démarrer : ${e.message}` }));
onmessage = async ({ data }) => {
  const py = await pret; const sortie = (s) => postMessage({ t: 'sortie', s: s + '\n' }); py.setStdout({ batched: sortie }); py.setStderr({ batched: sortie });
  const g = py.globals.get('dict')(); g.set('soc', py.globals.get('soc')); g.set('__name__', '__main__');
  try { await py.runPythonAsync(data.code, { globals: g, filename: 'script.py' }); postMessage({ t: 'fin' }); } catch (e) {
    const l = String(e.message).trimEnd().split('\n'); const i = l.findIndex((x) => x.includes('script.py')); postMessage({ t: 'fin', erreur: (i > 0 ? ['Traceback (most recent call last):', ...l.slice(i)] : l).join('\n') });
  } finally { g.destroy(); }
};
