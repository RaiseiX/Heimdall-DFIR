import * as Y from 'yjs';
import { Queryable, lireLiaisons } from './reportHistoryStore';
import { FRAGMENT } from './reportRichText';
import { EXTRA_KEYS } from './reportCustomSections';
import { CLES_SECTIONS } from './reportDraftMigration';

export const SEQ_MAX = '9223372036854775807';
export const LIMITE_LECTURE = 500;
export const LIGNES_MAX_PAR_REQUETE = 10000;

export class ErreurAnnulee extends Error {
  code = 'annule';
  constructor() {
    super('Requete abandonnee.');
  }
}

function verifierSignal(signal?: AbortSignal): void {
  if (signal && signal.aborted) throw new ErreurAnnulee();
}

export const NATURES_JOURNAL = [
  'ecriture', 'suppression', 'collage', 'mise_en_forme', 'validation_ia',
  'marque_ia', 'mixte', 'remplissage_ia', 'restauration',
] as const;

export interface FiltresHistorique {
  utilisateur?: string;
  section?: string;
  action?: string;
  depuis?: Date;
  jusqua?: Date;
  curseur?: string;
}

export interface EntreeLisible {
  seq_debut: string;
  seq_fin: string;
  utilisateur: { id: string; nom: string } | null;
  origine: string;
  nature: string;
  sections: string[];
  car_ajoutes: number;
  car_supprimes: number;
  nb_updates: number;
  nb_lignes: number;
  debut_at: Date;
  fin_at: Date;
}

interface Groupe extends EntreeLisible { minuteMin: number; minuteMax: number; }

export async function etatA(
  db: Queryable,
  caseId: string,
  seq: string,
  options: { exclureVersion?: string; signal?: AbortSignal } = {},
): Promise<{ doc: Y.Doc; baseSeq: string }> {
  verifierSignal(options.signal);
  const params: any[] = [caseId, seq];
  let exclusion = '';
  if (options.exclureVersion) {
    params.push(options.exclureVersion);
    exclusion = 'AND id <> $3';
  }
  const base = await db.query(
    `SELECT log_seq::text AS log_seq, ydoc FROM report_versions
     WHERE case_id = $1 AND log_seq IS NOT NULL AND log_seq <= $2::bigint ${exclusion}
     ORDER BY log_seq DESC, created_at DESC LIMIT 1`,
    params,
  );
  const doc = new Y.Doc();
  let baseSeq = '0';
  if (base.rows.length > 0) {
    Y.applyUpdate(doc, new Uint8Array(base.rows[0].ydoc));
    baseSeq = base.rows[0].log_seq;
  }
  let curseur = baseSeq;
  for (;;) {
    verifierSignal(options.signal);
    const { rows } = await db.query(
      `SELECT seq::text AS seq, update FROM report_update_log
       WHERE case_id = $1 AND seq > $2::bigint AND seq <= $3::bigint
       ORDER BY seq LIMIT ${LIMITE_LECTURE}`,
      [caseId, curseur, seq],
    );
    for (const r of rows) Y.applyUpdate(doc, new Uint8Array(r.update));
    if (rows.length < LIMITE_LECTURE) break;
    curseur = rows[rows.length - 1].seq;
  }
  return { doc, baseSeq };
}

function finaliser(g: Groupe): EntreeLisible {
  const { minuteMin: _a, minuteMax: _b, ...entree } = g;
  entree.sections = [...entree.sections].sort();
  return entree;
}

export async function lireHistorique(
  db: Queryable,
  caseId: string,
  filtres: FiltresHistorique,
  limite: number,
  signal?: AbortSignal,
): Promise<{ entrees: EntreeLisible[]; curseur_suivant: string | null }> {
  const conditions = ['l.case_id = $1', 'l.seq < $2::bigint', "l.nature <> 'relecture'"];
  const params: any[] = [caseId, filtres.curseur ?? SEQ_MAX];
  const ajouter = (sql: string, valeur: any) => {
    params.push(valeur);
    conditions.push(sql.replace('?', `$${params.length}`));
  };
  if (filtres.utilisateur) ajouter('l.user_id = ?::uuid', filtres.utilisateur);
  if (filtres.section) ajouter('? = ANY(l.sections)', filtres.section);
  if (filtres.action) ajouter('l.nature = ?', filtres.action);
  if (filtres.depuis) ajouter('l.fin_at >= ?', filtres.depuis);
  if (filtres.jusqua) ajouter('l.debut_at <= ?', filtres.jusqua);

  const entrees: Groupe[] = [];
  let courant: Groupe | null = null;
  let plus = false;
  let lignesLues = 0;
  let borne = filtres.curseur ?? SEQ_MAX;

  const lot = async () => {
    params[1] = borne;
    const { rows } = await db.query(
      `SELECT l.seq::text AS seq, l.user_id, COALESCE(NULLIF(u.full_name, ''), u.username) AS nom,
              l.origine, l.nature, l.sections, l.car_ajoutes, l.car_supprimes, l.nb_updates, l.debut_at, l.fin_at
       FROM report_update_log l LEFT JOIN users u ON u.id = l.user_id
       WHERE ${conditions.join(' AND ')}
       ORDER BY l.seq DESC LIMIT ${LIMITE_LECTURE}`,
      params,
    );
    return rows;
  };

  scan: for (;;) {
    verifierSignal(signal);
    const rows = await lot();
    for (const r of rows) {
      if (lignesLues >= LIGNES_MAX_PAR_REQUETE) { plus = true; break scan; }
      lignesLues += 1;
      const minute = Math.floor(new Date(r.debut_at).getTime() / 60000);
      const memeGroupe = courant !== null
        && (courant.utilisateur?.id ?? null) === (r.user_id ?? null)
        && courant.origine === r.origine
        && courant.nature === r.nature
        && minute >= courant.minuteMin - 1
        && minute <= courant.minuteMax + 1;
      if (courant && memeGroupe) {
        courant.seq_debut = r.seq;
        courant.sections = [...new Set([...courant.sections, ...r.sections])];
        courant.car_ajoutes += r.car_ajoutes;
        courant.car_supprimes += r.car_supprimes;
        courant.nb_updates += r.nb_updates;
        courant.nb_lignes += 1;
        if (new Date(r.debut_at) < new Date(courant.debut_at)) courant.debut_at = r.debut_at;
        if (new Date(r.fin_at) > new Date(courant.fin_at)) courant.fin_at = r.fin_at;
        courant.minuteMin = Math.min(courant.minuteMin, minute);
        courant.minuteMax = Math.max(courant.minuteMax, minute);
        continue;
      }
      if (entrees.length >= limite) { plus = true; break scan; }
      courant = {
        seq_debut: r.seq,
        seq_fin: r.seq,
        utilisateur: r.user_id ? { id: r.user_id, nom: r.nom ?? '' } : null,
        origine: r.origine,
        nature: r.nature,
        sections: [...r.sections],
        car_ajoutes: r.car_ajoutes,
        car_supprimes: r.car_supprimes,
        nb_updates: r.nb_updates,
        nb_lignes: 1,
        debut_at: r.debut_at,
        fin_at: r.fin_at,
        minuteMin: minute,
        minuteMax: minute,
      };
      entrees.push(courant);
    }
    if (rows.length < LIMITE_LECTURE) break;
    borne = rows[rows.length - 1].seq;
  }
  const finals = entrees.map(finaliser);
  const dernier = finals[finals.length - 1];
  return { entrees: finals, curseur_suivant: plus && dernier ? dernier.seq_debut : null };
}

export interface Segment {
  texte: string;
  auteur: { id: string; nom: string } | null;
  origine: string;
  modele: string | null;
  version_source: string | null;
}

export const SEGMENTS_MAX = 20000;

export interface BlocAttribue { type: string; segments: Segment[]; }
export interface SectionAttribuee { cle: string; blocs: BlocAttribue[]; }

interface Brut { client: number; texte: string; }

function segmentsBruts(texte: any): Brut[] {
  const sortie: Brut[] = [];
  for (let item = texte._start; item; item = item.right) {
    if (item.deleted) continue;
    const contenu = item.content;
    if (!contenu || typeof contenu.str !== 'string') continue;
    sortie.push({ client: item.id.client, texte: contenu.str });
  }
  return sortie;
}

function collecter(noeud: any, sortie: Array<{ type: string; bruts: Brut[] }>): void {
  const enfants: any[] = noeud.toArray();
  const textes = enfants.filter((e) => e instanceof Y.XmlText);
  if (textes.length > 0 && noeud instanceof Y.XmlElement) {
    sortie.push({ type: noeud.nodeName, bruts: textes.flatMap(segmentsBruts) });
  }
  for (const e of enfants) if (e instanceof Y.XmlElement) collecter(e, sortie);
}

export async function attribuer(db: Queryable, caseId: string, doc: Y.Doc): Promise<SectionAttribuee[]> {
  return (await attribuerBorne(db, caseId, doc)).sections;
}

export async function attribuerBorne(
  db: Queryable,
  caseId: string,
  doc: Y.Doc,
  segmentsMax: number = SEGMENTS_MAX,
): Promise<{ sections: SectionAttribuee[]; tronque: boolean }> {
  const extras = EXTRA_KEYS.filter((cle) => doc.getXmlFragment(FRAGMENT(cle)).length > 0);
  const brutes = [...CLES_SECTIONS, ...extras].map((cle) => {
    const blocs: Array<{ type: string; bruts: Brut[] }> = [];
    collecter(doc.getXmlFragment(FRAGMENT(cle)), blocs);
    return { cle, blocs: blocs.filter((b) => b.bruts.length > 0) };
  });
  const clients = new Set<number>();
  for (const s of brutes) for (const b of s.blocs) for (const r of b.bruts) clients.add(r.client);
  const liaisons = await lireLiaisons(db, caseId, [...clients]);
  const ids = [...new Set([...liaisons.values()].map((l) => l.user_id).filter(Boolean))];
  const noms = new Map<string, string>();
  if (ids.length > 0) {
    const { rows } = await db.query(
      "SELECT id, COALESCE(NULLIF(full_name, ''), username) AS nom FROM users WHERE id = ANY($1::uuid[])",
      [ids],
    );
    for (const r of rows) noms.set(r.id, r.nom);
  }
  let total = 0;
  let tronque = false;
  const sections = brutes.map((s) => ({
    cle: s.cle,
    blocs: s.blocs.flatMap((b) => {
      if (tronque) return [];
      const segments: Segment[] = [];
      for (const r of b.bruts) {
        const l = liaisons.get(String(r.client));
        const auteur = l && l.user_id ? { id: l.user_id as string, nom: noms.get(l.user_id) ?? '' } : null;
        const origine = l ? (l.origine as string) : 'inconnue';
        const modele = l ? (l.modele ?? null) : null;
        const versionSource = l ? (l.version_source ?? null) : null;
        const dernier = segments[segments.length - 1];
        if (dernier && dernier.auteur?.id === auteur?.id && dernier.origine === origine && dernier.modele === modele
          && dernier.version_source === versionSource) {
          dernier.texte += r.texte;
        } else {
          if (total >= segmentsMax) { tronque = true; break; }
          total += 1;
          segments.push({ texte: r.texte, auteur, origine, modele, version_source: versionSource });
        }
      }
      return segments.length > 0 ? [{ type: b.type, segments }] : [];
    }),
  }));
  return { sections, tronque };
}
