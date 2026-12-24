const { refValide, comparerRefs } = require('./reportLiensModele');
const { resoudreLiens, LIENS_RESOLUTION_MAX } = require('./reportLiensResolution');
const { idEvenementInterrogeable } = require('./reportLiensVersion');
const { assainirLibelle } = require('./reportMentionsModele');
const { lectureSeule } = require('./reportMentionsRecherche');
const { lireNumeros } = require('./reportPieces');
const logger = require('../config/logger').default;

const DELAI_PDF = '5s';
const PREUVES_CITEES_MAX = 1000;
const SOURCE_INTROUVABLE = '[source introuvable]';
const EMPREINTE_ABSENTE = 'empreinte non disponible';
const EMPREINTE_FIGEE_NON_CONFIRMEE = '(empreinte figée non confirmée au dossier)';

const aSources = (span) => span !== null && typeof span === 'object' && Object.prototype.hasOwnProperty.call(span, 'sources');

function sansSources(span) {
  const { sources, ...reste } = span;
  return reste;
}

function sourcesDe(span) {
  if (!span || typeof span !== 'object' || !Array.isArray(span.sources)) return [];
  if (span.sources.length === 0 || !span.sources.every(refValide)) return [];
  return span.sources;
}

const cleGroupe = (refs) => JSON.stringify(refs.map((r) => [r.t, r.id, r.v, r.d ?? null, r.h ?? null]));
const cleRef = (r) => `${r.t}:${r.id}`;

function parcourirListes(blocs, visiteur) {
  if (!Array.isArray(blocs)) return blocs;
  return blocs.map((b) => {
    if (!b || typeof b !== 'object') return b;
    switch (b.type) {
      case 'paragraph':
      case 'heading':
        return { ...b, spans: visiteur(b.spans) };
      case 'bulletList':
      case 'orderedList':
        return { ...b, items: Array.isArray(b.items) ? b.items.map((it) => parcourirListes(it, visiteur)) : b.items };
      case 'taskList':
        return { ...b, items: Array.isArray(b.items) ? b.items.map((it) => ({ ...it, blocs: parcourirListes(it.blocs, visiteur) })) : b.items };
      case 'blockquote':
      case 'callout':
        return { ...b, blocs: parcourirListes(b.blocs, visiteur) };
      case 'table':
        return {
          ...b,
          rows: Array.isArray(b.rows) ? b.rows.map((r) => ({ ...r, cells: Array.isArray(r.cells) ? r.cells.map((c) => visiteur(c)) : r.cells })) : b.rows,
        };
      default:
        return b;
    }
  });
}

function groupes(spans) {
  const sortie = [];
  let courant = null;
  spans.forEach((s, i) => {
    const refs = sourcesDe(s);
    if (refs.length === 0) {
      courant = null;
      return;
    }
    const cle = cleGroupe(refs);
    if (courant && courant.cle === cle) {
      courant.fin = i;
    } else {
      courant = { cle, refs, debut: i, fin: i };
      sortie.push(courant);
    }
  });
  return sortie;
}

function collecter(blocs) {
  const groupesTrouves = [];
  let malformes = 0;
  for (const liste of Object.values(blocs || {})) {
    parcourirListes(liste, (spans) => {
      if (!Array.isArray(spans)) return spans;
      for (const g of groupes(spans)) groupesTrouves.push(g);
      for (const s of spans) if (aSources(s) && sourcesDe(s).length === 0) malformes += 1;
      return spans;
    });
  }
  return { groupes: groupesTrouves, malformes };
}

function refsUniques(groupesTrouves, type) {
  const vues = new Set();
  const sortie = [];
  for (const g of groupesTrouves) {
    for (const r of g.refs) {
      if (type && r.t !== type) continue;
      const cle = `${cleRef(r)}:${r.v}`;
      if (vues.has(cle)) continue;
      vues.add(cle);
      sortie.push(r);
    }
  }
  return sortie;
}

const estPool = (db) => typeof db.connect === 'function' && typeof db.release !== 'function';

function horodatage(valeur) {
  const d = valeur instanceof Date ? valeur : new Date(String(valeur));
  if (Number.isNaN(d.getTime())) return null;
  return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

const texteSur = (v) => assainirLibelle(typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v));
const sha = (v) => (typeof v === 'string' && /^[0-9a-fA-F]{64}$/.test(v) ? v.toLowerCase() : null);

async function preuvesCitees(db, caseId, blocs) {
  const { groupes: trouves } = collecter(blocs);
  const tous = [...new Set(refsUniques(trouves, 'preuve').map((r) => r.id.toLowerCase()))];
  if (tous.length > PREUVES_CITEES_MAX) {
    logger.warn('[report-liens-pdf] pieces citees au dela de la limite de numerotation', { citees: tous.length, limite: PREUVES_CITEES_MAX });
  }
  const ids = tous.slice(0, PREUVES_CITEES_MAX);
  if (ids.length === 0) return [];
  const { rows } = await db.query('SELECT id::text AS id FROM evidence WHERE case_id = $1 AND id = ANY($2::uuid[])', [caseId, ids]);
  const presentes = new Set(rows.map((r) => String(r.id).toLowerCase()));
  return ids.filter((id) => presentes.has(id));
}

async function lireDetails(db, caseId, idsPreuves, idsEvenements) {
  const preuves = new Map();
  const evenements = new Map();
  if (idsPreuves.length > 0) {
    const { rows } = await db.query(
      `SELECT id::text AS id, COALESCE(NULLIF(original_filename, ''), name) AS nom, hash_sha256, created_at
         FROM evidence WHERE case_id = $1 AND id = ANY($2::uuid[])`,
      [caseId, idsPreuves],
    );
    for (const r of rows) preuves.set(String(r.id).toLowerCase(), r);
  }
  const sures = idsEvenements.filter(idEvenementInterrogeable);
  if (sures.length > 0) {
    const { rows } = await db.query(
      `SELECT id::text AS id, timestamp, artifact_type, event_id, host_name, evidence_id::text AS evidence_id
         FROM collection_timeline WHERE case_id = $1 AND id = ANY($2::bigint[])`,
      [caseId, sures],
    );
    for (const r of rows) evenements.set(String(r.id), r);
  }
  return { preuves, evenements };
}

function notePreuve(numero, ligne, ref, supprimee) {
  const n = numero === undefined ? '?' : numero;
  const figee = sha(ref.h);
  if (supprimee || !ligne) {
    return `Pièce ${n} : ${figee ? `SHA-256 ${figee}` : EMPREINTE_ABSENTE} · supprimée`;
  }
  const courante = sha(ligne.hash_sha256);
  const retenue = figee || courante;
  const empreinte = retenue ? `SHA-256 ${retenue}${figee && !courante ? ` ${EMPREINTE_FIGEE_NON_CONFIRMEE}` : ''}` : EMPREINTE_ABSENTE;
  const parties = [`Pièce ${n} : ${texteSur(ligne.nom)}`, empreinte];
  const verse = horodatage(ligne.created_at);
  if (verse) parties.push(`versée au dossier le ${verse}`);
  if (figee && courante && figee !== courante) parties.push(`empreinte actuelle différente : ${courante}`);
  return parties.join(' · ');
}

function noteEvenement(ligne, numeros) {
  const ts = ligne.timestamp === null || ligne.timestamp === undefined ? null : horodatage(ligne.timestamp);
  const parties = [ts ? `Événement du ${ts}` : 'Événement sans horodatage'];
  const artefact = [texteSur(ligne.artifact_type), ligne.event_id === null || ligne.event_id === undefined ? '' : texteSur(ligne.event_id)].filter(Boolean).join(' ');
  if (artefact) parties.push(artefact);
  const hote = texteSur(ligne.host_name);
  if (hote) parties.push(hote);
  let note = parties.join(' · ');
  const numero = ligne.evidence_id ? numeros.get(String(ligne.evidence_id).toLowerCase()) : undefined;
  if (numero !== undefined) note += ` (pièce ${numero})`;
  return note;
}

async function resoudreLiensPourPdf(db, caseId, blocs, options = {}) {
  const maintenant = options.maintenant instanceof Date ? options.maintenant : new Date();
  const { groupes: trouves, malformes } = collecter(blocs);
  if (trouves.length === 0 && malformes === 0) return blocs;

  const toutes = refsUniques(trouves, null);
  const aResoudre = toutes.slice(0, LIENS_RESOLUTION_MAX);
  const nonVerifiees = new Set(toutes.slice(LIENS_RESOLUTION_MAX).map((r) => `${cleRef(r)}:${r.v}`));

  const travail = async (client) => {
    const resolutions = new Map();
    if (aResoudre.length > 0) {
      const resultat = await resoudreLiens(client, caseId, aResoudre, maintenant);
      for (const r of resultat.resolutions) resolutions.set(`${r.t}:${r.id}:${r.v}`, r);
    }
    const statutDe = (r) => (nonVerifiees.has(`${cleRef(r)}:${r.v}`) ? { statut: 'introuvable' } : resolutions.get(`${cleRef(r)}:${r.v}`) || { statut: 'introuvable' });
    const idsPreuves = [...new Set(aResoudre.filter((r) => r.t === 'preuve').map((r) => r.id.toLowerCase()))];
    const idsEvenements = [...new Set(aResoudre.filter((r) => r.t === 'evenement').flatMap((r) => {
      const s = statutDe(r);
      return s.statut === 'deplacee' && s.actuel && s.actuel.id ? [r.id, String(s.actuel.id)] : [r.id];
    }))];
    const details = await lireDetails(client, caseId, idsPreuves, idsEvenements);
    let numeros = options.numeros instanceof Map ? options.numeros : null;
    if (!numeros) {
      const evidences = new Set(idsPreuves);
      for (const e of details.evenements.values()) if (e.evidence_id) evidences.add(String(e.evidence_id).toLowerCase());
      numeros = await lireNumeros(client, caseId, [...evidences]);
    }
    return { statutDe, details, numeros };
  };

  const { statutDe, details, numeros } = estPool(db)
    ? await lectureSeule(db, DELAI_PDF, travail)
    : await travail(db);

  const spansDeNotes = (refs) => {
    const sortie = [];
    const vus = new Set();
    const triees = [...refs].sort((a, b) => comparerRefs(a, b));
    for (const ref of triees.filter((r) => r.t === 'preuve')) {
      const id = ref.id.toLowerCase();
      if (vus.has(id)) continue;
      vus.add(id);
      const s = statutDe(ref);
      const ligne = details.preuves.get(id);
      const numero = numeros.get(id);
      if (s.statut === 'supprimee') {
        sortie.push({ text: '', appel: `(pièce ${numero === undefined ? '?' : numero})`, note: notePreuve(numero, null, ref, true) });
      } else if (!ligne) {
        sortie.push({ text: '', note: SOURCE_INTROUVABLE });
      } else {
        sortie.push({ text: '', appel: `(pièce ${numero === undefined ? '?' : numero})`, note: notePreuve(numero, ligne, ref, false) });
      }
    }
    for (const ref of triees.filter((r) => r.t === 'evenement')) {
      const cle = cleRef(ref);
      if (vus.has(cle)) continue;
      vus.add(cle);
      const s = statutDe(ref);
      const idCourant = s.statut === 'deplacee' && s.actuel && s.actuel.id ? String(s.actuel.id) : ref.id;
      const ligne = details.evenements.get(idCourant);
      sortie.push({ text: '', note: ligne ? noteEvenement(ligne, numeros) : SOURCE_INTROUVABLE });
    }
    return sortie;
  };

  const sortie = {};
  for (const [nom, liste] of Object.entries(blocs)) {
    sortie[nom] = parcourirListes(liste, (spans) => {
      if (!Array.isArray(spans)) return spans;
      const gs = groupes(spans);
      if (gs.length === 0 && !spans.some(aSources)) return spans;
      const finsDe = new Map(gs.map((g) => [g.fin, g]));
      const resultat = [];
      spans.forEach((s, i) => {
        resultat.push(aSources(s) ? sansSources(s) : s);
        const g = finsDe.get(i);
        if (g) resultat.push(...spansDeNotes(g.refs));
      });
      return resultat;
    });
  }
  return sortie;
}

module.exports = { resoudreLiensPourPdf, preuvesCitees, PREUVES_CITEES_MAX, SOURCE_INTROUVABLE, EMPREINTE_ABSENTE };
