const { resoudreMentions } = require('./reportMentionsResolution');
const { neutraliserIoc, estDeConfiance } = require('./reportNeutralisation');
const { mentionValide, estTypeIoc } = require('./reportMentionsModele');
const { lectureSeule } = require('./reportMentionsRecherche');
const { declencherChemins } = require('./reportMentionsChemins');

const DELAI_PDF = '5s';
const MENTIONS_PDF_MAX = 500;

const TEXTE_HORS_DOSSIER = '[mention hors dossier]';

const LIBELLES_TYPE = Object.freeze({
  hote: 'hôte',
  compte: 'compte',
  preuve: 'preuve',
  ip: 'adresse IP',
  domain: 'domaine',
  url: 'URL',
  hash_md5: 'empreinte MD5',
  hash_sha1: 'empreinte SHA-1',
  hash_sha256: 'empreinte SHA-256',
  chemin: 'chemin',
});

const LIBELLES_ETAT = Object.freeze({
  resolue: 'vérifiée',
  modifiee: "modifiée depuis l'insertion",
  supprimee: 'supprimée',
  introuvable: 'introuvable',
  hors_dossier: 'hors dossier',
  en_attente: 'index des chemins en construction',
});

const porteMention = (span) => span !== null && typeof span === 'object' && Object.prototype.hasOwnProperty.call(span, 'mention');

function sansMention(span) {
  const { mention, ...reste } = span;
  return reste;
}

function mentionDe(span) {
  if (!span || typeof span !== 'object' || !span.mention || typeof span.mention !== 'object') return null;
  const candidate = { type: span.mention.type, id: span.mention.id, libelle: span.mention.type === 'chemin' ? span.mention.id : span.text };
  if (span.mention.empreinte !== undefined) candidate.empreinte = span.mention.empreinte;
  return mentionValide(candidate) ? candidate : null;
}

function parcourirSpans(spans, visiteur) {
  if (!Array.isArray(spans)) return spans;
  return spans.map(visiteur);
}

function parcourirBlocs(blocs, visiteur) {
  if (!Array.isArray(blocs)) return blocs;
  return blocs.map((b) => {
    if (!b || typeof b !== 'object') return b;
    switch (b.type) {
      case 'paragraph':
      case 'heading':
        return { ...b, spans: parcourirSpans(b.spans, visiteur) };
      case 'bulletList':
      case 'orderedList':
        return { ...b, items: Array.isArray(b.items) ? b.items.map((it) => parcourirBlocs(it, visiteur)) : b.items };
      case 'taskList':
        return { ...b, items: Array.isArray(b.items) ? b.items.map((it) => ({ ...it, blocs: parcourirBlocs(it.blocs, visiteur) })) : b.items };
      case 'blockquote':
      case 'callout':
        return { ...b, blocs: parcourirBlocs(b.blocs, visiteur) };
      case 'table':
        return {
          ...b,
          rows: Array.isArray(b.rows) ? b.rows.map((r) => ({ ...r, cells: Array.isArray(r.cells) ? r.cells.map((c) => parcourirSpans(c, visiteur)) : r.cells })) : b.rows,
        };
      default:
        return b;
    }
  });
}

function collecter(blocs) {
  const trouvees = [];
  let malformees = 0;
  for (const liste of Object.values(blocs || {})) {
    parcourirBlocs(liste, (span) => {
      const m = mentionDe(span);
      if (m) trouvees.push(m);
      else if (porteMention(span)) malformees += 1;
      return span;
    });
  }
  return { trouvees, malformees };
}

const cle = (m) => `${m.type}:${m.id}`;

const texteImprime = (m, statut, confiance) => {
  if (statut === 'hors_dossier') return TEXTE_HORS_DOSSIER;
  if (!estTypeIoc(m.type)) return m.libelle;
  return estDeConfiance(m.type, m.libelle, confiance) ? m.libelle : neutraliserIoc(m.type, m.libelle);
};

async function resoudreMentionsPourPdf(db, caseId, blocs, maintenant = new Date(), options = {}) {
  const confiance = options.confiance || null;
  const { trouvees, malformees } = collecter(blocs);
  if (trouvees.length === 0 && malformees === 0) return { blocs, annexe: null };

  const uniques = [];
  const vues = new Set();
  for (const m of trouvees) {
    if (vues.has(cle(m))) continue;
    vues.add(cle(m));
    uniques.push(m);
  }
  if (uniques.some((m) => m.type === 'chemin')) {
    const declencher = options.declencher || ((id) => declencherChemins(db, id));
    Promise.resolve().then(() => declencher(caseId)).catch(() => undefined);
  }
  const aResoudre = uniques.slice(0, MENTIONS_PDF_MAX);
  const nonVerifiees = new Set(uniques.slice(MENTIONS_PDF_MAX).map(cle));

  let verifieLe = maintenant.toISOString();
  const statuts = new Map();
  if (aResoudre.length > 0) {
    const resultat = await lectureSeule(db, DELAI_PDF, (client) => resoudreMentions(client, caseId, aResoudre, maintenant));
    verifieLe = resultat.verifie_le;
    for (const r of resultat.resolutions) statuts.set(cle(r), r.statut);
  }
  const statutDe = (m) => statuts.get(cle(m)) || 'hors_dossier';
  const texteDe = (m) => (nonVerifiees.has(cle(m)) ? texteImprime(m, 'resolue', confiance) : texteImprime(m, statutDe(m), confiance));

  const sortie = {};
  for (const [nom, liste] of Object.entries(blocs)) {
    sortie[nom] = parcourirBlocs(liste, (span) => {
      const m = mentionDe(span);
      if (!m) return porteMention(span) ? sansMention(span) : span;
      return { ...sansMention(span), text: texteDe(m) };
    });
  }

  if (aResoudre.length === 0) return { blocs: sortie, annexe: null };
  const lignes = aResoudre.map((m) => {
    const statut = statutDe(m);
    return { libelle: texteImprime(m, statut, confiance), type: LIBELLES_TYPE[m.type], etat: LIBELLES_ETAT[statut] };
  });
  return { blocs: sortie, annexe: { verifieLe: new Date(verifieLe), lignes, autres: nonVerifiees.size } };
}

module.exports = { resoudreMentionsPourPdf, LIBELLES_TYPE, LIBELLES_ETAT, TEXTE_HORS_DOSSIER, MENTIONS_PDF_MAX };
