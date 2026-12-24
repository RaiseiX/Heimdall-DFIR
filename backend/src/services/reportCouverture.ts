import { brouillonDepuisEtat } from './reportBrouillonEtat';
import { ALL_SECTION_KEYS } from './reportCustomSections';
import { createHash } from 'crypto';
import { assainirLibelle } from './reportMentionsModele';
import { INVISIBLES_RE } from './reportNeutralisation';
import { horodatageIso, idEvenementInterrogeable } from './reportLiensVersion';
import type { Bloc, Span } from './reportRichText';
import type { BlocSource } from './reportBlocsModele';
import type { Ref } from './reportLiensModele';

type Base = { query: (sql: string, params?: unknown[]) => Promise<{ rows: any[] }> };

export const ELEMENTS_PAR_TYPE_MAX = 500;
export const ECARTS_MAX = 2000;

export type TypeElement = 'evenement' | 'ioc' | 'preuve';
export type Motif = 'signet' | 'ioc_confirme' | 'preuve';
export type StatutCouverture = 'couvert' | 'cite_sans_lien' | 'ecarte' | 'non_couvert';

export type ElementImportant = {
  type: TypeElement;
  id: string;
  libelle: string;
  ts?: string;
  motif: Motif;
  valeurs: Record<string, unknown>;
  valeur?: string;
};

export type ElementCouverture = Omit<ElementImportant, 'valeurs' | 'valeur'> & {
  statut: StatutCouverture;
  ecart?: { raison: string; par: string | null; le: string };
  ecart_perime?: true;
};

const { canonicalize } = require('./auditChain');

const EVT_RE = /^evt:([1-9]\d{0,18})$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const IOC_TYPES = new Set(['ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256']);

const RAISON_CONTROLES_RE = new RegExp('[\\u0000-\\u001F\\u007F-\\u009F]');
export const RAISON_MIN = 3;
export const RAISON_MAX = 300;

export function raisonValide(raison: unknown): raison is string {
  if (typeof raison !== 'string') return false;
  if (raison !== raison.trim()) return false;
  if (raison.length < RAISON_MIN || raison.length > RAISON_MAX) return false;
  return !RAISON_CONTROLES_RE.test(raison) && !INVISIBLES_RE.test(raison);
}

export const MOTIF_PAR_TYPE: Record<TypeElement, Motif> = { evenement: 'signet', ioc: 'ioc_confirme', preuve: 'preuve' };

export function idElementValide(type: string, id: string): boolean {
  if (type === 'evenement') return /^[1-9]\d{0,18}$/.test(id) && idEvenementInterrogeable(id);
  if (type === 'ioc' || type === 'preuve') return UUID_RE.test(id);
  return false;
}

async function horodatagesEvenements(db: Base, caseId: string, ids: string[]): Promise<Map<string, string>> {
  const sortie = new Map<string, string>();
  const sures = ids.filter(idEvenementInterrogeable);
  if (sures.length === 0) return sortie;
  const { rows } = await db.query(
    'SELECT id::text AS id, timestamp FROM collection_timeline WHERE case_id = $1 AND id = ANY($2::bigint[])',
    [caseId, sures],
  );
  for (const r of rows) {
    const ts = horodatageIso(r.timestamp);
    if (ts !== null) sortie.set(String(r.id), ts);
  }
  return sortie;
}

function empreinteOuNulle(v: unknown): string | null {
  return typeof v === 'string' && /^[0-9a-fA-F]{64}$/.test(v) ? v.toLowerCase() : null;
}

export async function elementsImportants(db: Base, caseId: string): Promise<{ elements: ElementImportant[]; tronque: boolean }> {
  const limite = ELEMENTS_PAR_TYPE_MAX + 1;
  let tronque = false;
  const elements: ElementImportant[] = [];

  const signets = await db.query(
    `SELECT artifact_ref, title FROM timeline_bookmarks
      WHERE case_id = $1 AND artifact_ref ~ '^evt:[1-9][0-9]{0,18}$'
      ORDER BY created_at DESC, id LIMIT ${limite}`,
    [caseId],
  );
  if (signets.rows.length > ELEMENTS_PAR_TYPE_MAX) tronque = true;
  const titres = new Map<string, string>();
  for (const r of signets.rows.slice(0, ELEMENTS_PAR_TYPE_MAX)) {
    const m = EVT_RE.exec(String(r.artifact_ref));
    if (m && !titres.has(m[1])) titres.set(m[1], assainirLibelle(r.title ?? ''));
  }
  const horodatages = await horodatagesEvenements(db, caseId, [...titres.keys()]);
  for (const [id, titre] of titres) {
    const ts = horodatages.get(id);
    elements.push({
      type: 'evenement',
      id,
      libelle: titre,
      ...(ts !== undefined ? { ts } : {}),
      motif: 'signet',
      valeurs: { titre, evenement_id: id, ...(ts !== undefined ? { evenement_ts: ts } : {}) },
    });
  }

  const iocs = await db.query(
    `SELECT id::text AS id, ioc_type::text AS ioc_type, value, is_malicious, severity FROM iocs
      WHERE case_id = $1 AND is_malicious = true
      ORDER BY created_at DESC, id LIMIT ${limite}`,
    [caseId],
  );
  if (iocs.rows.length > ELEMENTS_PAR_TYPE_MAX) tronque = true;
  for (const r of iocs.rows.slice(0, ELEMENTS_PAR_TYPE_MAX)) {
    const valeur = String(r.value ?? '');
    elements.push({
      type: 'ioc',
      id: String(r.id),
      libelle: assainirLibelle(valeur),
      motif: 'ioc_confirme',
      valeur,
      valeurs: { value: valeur, ioc_type: r.ioc_type ?? null, is_malicious: r.is_malicious === true, severity: r.severity ?? null },
    });
  }

  const preuves = await db.query(
    `SELECT id::text AS id, COALESCE(NULLIF(original_filename, ''), name) AS libelle, hash_sha256 FROM evidence
      WHERE case_id = $1
      ORDER BY created_at, id LIMIT ${limite}`,
    [caseId],
  );
  if (preuves.rows.length > ELEMENTS_PAR_TYPE_MAX) tronque = true;
  for (const r of preuves.rows.slice(0, ELEMENTS_PAR_TYPE_MAX)) {
    const nom = assainirLibelle(r.libelle ?? '');
    elements.push({
      type: 'preuve',
      id: String(r.id),
      libelle: nom,
      motif: 'preuve',
      valeurs: { nom, sha256: empreinteOuNulle(r.hash_sha256) },
    });
  }
  return { elements, tronque };
}

export async function elementDuDossier(db: Base, caseId: string, type: string, id: string): Promise<ElementImportant | null> {
  if (!idElementValide(type, id)) return null;
  if (type === 'evenement') {
    const { rows } = await db.query(
      `SELECT title FROM timeline_bookmarks WHERE case_id = $1 AND artifact_ref = $2 ORDER BY created_at DESC, id LIMIT 1`,
      [caseId, `evt:${id}`],
    );
    if (rows.length === 0) return null;
    const titre = assainirLibelle(rows[0].title ?? '');
    const ts = (await horodatagesEvenements(db, caseId, [id])).get(id);
    return {
      type: 'evenement', id, libelle: titre, ...(ts !== undefined ? { ts } : {}), motif: 'signet',
      valeurs: { titre, evenement_id: id, ...(ts !== undefined ? { evenement_ts: ts } : {}) },
    };
  }
  if (type === 'ioc') {
    const { rows } = await db.query(
      `SELECT id::text AS id, ioc_type::text AS ioc_type, value, is_malicious, severity FROM iocs
        WHERE case_id = $1 AND id = $2::uuid AND is_malicious = true LIMIT 1`,
      [caseId, id],
    );
    if (rows.length === 0) return null;
    const r = rows[0];
    const valeur = String(r.value ?? '');
    return {
      type: 'ioc', id, libelle: assainirLibelle(valeur), motif: 'ioc_confirme', valeur,
      valeurs: { value: valeur, ioc_type: r.ioc_type ?? null, is_malicious: r.is_malicious === true, severity: r.severity ?? null },
    };
  }
  const { rows } = await db.query(
    `SELECT id::text AS id, COALESCE(NULLIF(original_filename, ''), name) AS libelle, hash_sha256 FROM evidence
      WHERE case_id = $1 AND id = $2::uuid LIMIT 1`,
    [caseId, id],
  );
  if (rows.length === 0) return null;
  const nom = assainirLibelle(rows[0].libelle ?? '');
  return { type: 'preuve', id, libelle: nom, motif: 'preuve', valeurs: { nom, sha256: empreinteOuNulle(rows[0].hash_sha256) } };
}

export function condenserValeurs(valeurs: Record<string, unknown>): string {
  return createHash('sha256').update(JSON.stringify(canonicalize(valeurs)), 'utf8').digest('hex');
}

export type VisiteDocument = {
  section: string;
  paragraphe?: Extract<Bloc, { type: 'paragraph' }>;
  blocSource?: BlocSource;
  spans: Span[];
};

export function parcourirBlocs(blocs: Bloc[], section: string, visiter: (v: VisiteDocument) => void): void {
  for (const b of blocs) {
    switch (b.type) {
      case 'paragraph':
        visiter({ section, paragraphe: b, spans: b.spans });
        break;
      case 'heading':
        visiter({ section, spans: b.spans });
        break;
      case 'bulletList':
      case 'orderedList':
        for (const item of b.items) parcourirBlocs(item, section, visiter);
        break;
      case 'taskList':
        for (const item of b.items) parcourirBlocs(item.blocs, section, visiter);
        break;
      case 'blocSource':
        visiter({ section, spans: [], blocSource: b.bloc });
        break;
      case 'blockquote':
        parcourirBlocs(b.blocs, section, visiter);
        break;
      case 'callout':
        visiter({ section, spans: [{ text: b.title }] });
        parcourirBlocs(b.blocs, section, visiter);
        break;
      case 'table':
        for (const ligne of b.rows) for (const cellule of ligne.cells) visiter({ section, spans: cellule });
        break;
      default:
        break;
    }
  }
}

export type LectureDocument = {
  couverts: Set<string>;
  refs: Ref[];
  texte: string;
  iaNonValidee: string[];
  nonSources: { section: string; extrait: string }[];
  preuvesCitees: number;
};

const EXTRAIT_MAX = 120;

export function lireDocument(ydoc: Uint8Array): LectureDocument {
  const etat = brouillonDepuisEtat(ydoc);
  const couverts = new Set<string>();
  const preuves = new Set<string>();
  const refs: Ref[] = [];
  const morceaux: string[] = [];
  const nonSources: { section: string; extrait: string }[] = [];
  for (const section of ALL_SECTION_KEYS) {
    if (etat.titres?.[section]) morceaux.push(etat.titres[section]);
    parcourirBlocs(etat.blocs[section] ?? [], section, (v) => {
      if (v.blocSource) {
        const b = v.blocSource;
        if (b.type === 'ioc' && typeof b.ref === 'string') couverts.add(`ioc:${b.ref}`);
        else if (b.type === 'preuve' && typeof b.ref === 'string') {
          couverts.add(`preuve:${b.ref}`);
          preuves.add(b.ref.toLowerCase());
        } else if (b.type === 'evenement' && b.ref !== null && typeof b.ref === 'object') couverts.add(`evenement:${b.ref.id}`);
        return;
      }
      let sourcee = false;
      let texte = '';
      for (const s of v.spans) {
        texte += s.text;
        if (s.sources && s.sources.length > 0) {
          sourcee = true;
          for (const r of s.sources) {
            couverts.add(`${r.t}:${r.id}`);
            if (r.t === 'preuve') preuves.add(r.id.toLowerCase());
            refs.push(r);
          }
        }
        if (s.mention) {
          sourcee = true;
          if (s.mention.type === 'preuve') couverts.add(`preuve:${s.mention.id}`);
          else if (IOC_TYPES.has(s.mention.type)) couverts.add(`ioc:${s.mention.id}`);
        }
        if (typeof s.link === 'string' && s.link.includes('/cases/')) sourcee = true;
      }
      morceaux.push(texte);
      if (v.paragraphe && v.paragraphe.nature === 'constat' && !sourcee && texte.trim().length > 0) {
        nonSources.push({ section, extrait: assainirLibelle(texte.trim(), EXTRAIT_MAX) });
      }
    });
  }
  const iaNonValidee = ALL_SECTION_KEYS.filter((s) => etat.iaNonValidee[s] === true);
  return { couverts, refs, texte: morceaux.join('\n'), iaNonValidee, nonSources, preuvesCitees: preuves.size };
}

type EcartLu = { raison: string; par: string | null; le: string; valeurs_sha256: string | null };

async function ecartsActifs(db: Base, caseId: string): Promise<Map<string, EcartLu>> {
  const { rows } = await db.query(
    `SELECT e.element_type, e.element_id, e.raison, e.valeurs_sha256, e.cree_par::text AS cree_par, e.cree_le,
            COALESCE(NULLIF(u.full_name, ''), u.username) AS par_nom
       FROM report_couverture_ecarts e LEFT JOIN users u ON u.id = e.cree_par
      WHERE e.case_id = $1 AND e.retire_le IS NULL
      ORDER BY e.id LIMIT ${ECARTS_MAX}`,
    [caseId],
  );
  const sortie = new Map<string, EcartLu>();
  for (const r of rows) {
    const le = horodatageIso(r.cree_le);
    const par = typeof r.par_nom === 'string' && r.par_nom ? assainirLibelle(r.par_nom) : (r.cree_par ?? null);
    sortie.set(`${r.element_type}:${r.element_id}`, { raison: String(r.raison), par, le: le ?? '', valeurs_sha256: typeof r.valeurs_sha256 === 'string' ? r.valeurs_sha256.trim() : null });
  }
  return sortie;
}

export async function couverture(
  db: Base,
  caseId: string,
  ydoc: Uint8Array,
): Promise<{ elements: ElementCouverture[]; tronque: boolean }> {
  const { elements, tronque } = await elementsImportants(db, caseId);
  const lecture = lireDocument(ydoc);
  const ecarts = await ecartsActifs(db, caseId);
  const sortie = elements.map((e): ElementCouverture => {
    const { valeurs: _valeurs, valeur, ...visible } = e;
    const cle = `${e.type}:${e.id}`;
    if (lecture.couverts.has(cle)) return { ...visible, statut: 'couvert' };
    const lu = ecarts.get(cle);
    if (lu) {
      if (lu.valeurs_sha256 !== condenserValeurs(e.valeurs)) return { ...visible, statut: 'non_couvert', ecart_perime: true };
      return { ...visible, statut: 'ecarte', ecart: { raison: lu.raison, par: lu.par, le: lu.le } };
    }
    if (e.type === 'ioc' && valeur && valeur.length > 0 && lecture.texte.includes(valeur)) return { ...visible, statut: 'cite_sans_lien' };
    return { ...visible, statut: 'non_couvert' };
  });
  return { elements: sortie, tronque };
}
