const RE_CLE = /^[a-z0-9-]{1,40}$/;
const RE_VALEUR = /^[\w\s"#.,-]{1,200}$/;
const PX_PAR_PT = 4 / 3;
const REPERES_MAX = 200;

const VARIANTES = [
  ['normal', '400', 'normal'],
  ['gras', '700', 'normal'],
  ['italique', '400', 'italic'],
  ['grasItalique', '700', 'italic'],
];

export const familleRapport = (cle) => `Heimdall Rapport ${cle}`;

const policeValide = (p) => Boolean(p) && typeof p.cle === 'string' && RE_CLE.test(p.cle)
  && Boolean(p.fichiers) && Boolean(p.empreintes);

export function variablesCss(reponse) {
  if (!reponse || !reponse.css || typeof reponse.css !== 'object') return null;
  const polices = (reponse.polices || []).filter(policeValide);
  const sortie = {};
  for (const [cle, valeur] of Object.entries(reponse.css)) {
    if (!cle.startsWith('--rpt-') || typeof valeur !== 'string' || !RE_VALEUR.test(valeur)) continue;
    let v = valeur;
    if (cle.startsWith('--rpt-police-')) {
      const p = polices.find((x) => valeur.startsWith(`"${x.famille}"`));
      if (p) v = `"${familleRapport(p.cle)}", ${valeur}`;
    }
    sortie[cle] = v;
  }
  return sortie;
}

export function descripteursPolices(polices) {
  return (polices || []).filter(policeValide).flatMap((p) => VARIANTES
    .filter(([v]) => typeof p.fichiers[v] === 'string' && typeof p.empreintes[v] === 'string')
    .map(([v, weight, style]) => ({
      famille: familleRapport(p.cle), fichier: p.fichiers[v], empreinte: p.empreintes[v], weight, style,
    })));
}

const chargees = new Map();

export function viderCachePolices() {
  chargees.clear();
}

function chargerUne(d, { lire, FontFaceCls, fonts }) {
  const cle = `${d.fichier}:${d.empreinte}`;
  if (!chargees.has(cle)) {
    const promesse = (async () => {
      const octets = await lire(d.fichier, d.empreinte);
      const face = new FontFaceCls(d.famille, octets, { weight: d.weight, style: d.style });
      await face.load();
      fonts.add(face);
    })();
    chargees.set(cle, promesse);
    promesse.catch(() => chargees.delete(cle));
  }
  return chargees.get(cle);
}

export async function chargerPolices(polices, {
  lire,
  FontFaceCls = typeof FontFace === 'undefined' ? undefined : FontFace,
  fonts = typeof document === 'undefined' ? undefined : document.fonts,
} = {}) {
  const descripteurs = descripteursPolices(polices);
  if (descripteurs.length === 0) return 'pret';
  if (!FontFaceCls || !fonts) return 'indisponibles';
  const resultats = await Promise.allSettled(descripteurs.map((d) => chargerUne(d, { lire, FontFaceCls, fonts })));
  return resultats.every((r) => r.status === 'fulfilled') ? 'pret' : 'indisponibles';
}

export function finsDePage(hauteurPx, hauteurUtile) {
  const pt = parseFloat(hauteurUtile);
  if (!Number.isFinite(pt) || pt <= 0) return [];
  const pas = pt * PX_PAR_PT;
  const n = Math.min(REPERES_MAX, Math.floor(hauteurPx / pas));
  return Array.from({ length: Math.max(0, n) }, (_, i) => Math.round((i + 1) * pas));
}
