import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { reportsAPI } from '../../../utils/api';
import { SECTIONS_EDITEUR } from '../editor/sections';
import {
  NOM_SOURCE, ajouterRefs, horodatageUtc, liensValides, plagesSource, poserSource, refValide,
} from '../collab/lienSource';

export const RAISON_MIN = 3;
export const RAISON_MAX = 300;
export const LIMITE_CANDIDATS = 20;
const TYPES = ['evenement', 'ioc', 'preuve'];
const A_TRAITER = ['non_couvert', 'cite_sans_lien'];
const CONTROLES = /[\u0000-\u001F\u007F-\u009F]/;
const INVISIBLES = /[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]/;

export function validerRaison(raison) {
  if (typeof raison !== 'string' || raison.length < RAISON_MIN) return 'courte';
  if (raison !== raison.trim()) return 'espaces';
  if (raison.length > RAISON_MAX) return 'longue';
  if (CONTROLES.test(raison) || INVISIBLES.test(raison)) return 'controle';
  return null;
}

const REPOS = { statut: 'repos', elements: [], ecartes: [], tronque: false, delai: false };

function lire(data) {
  if (!data || !Array.isArray(data.elements)) return null;
  const valides = data.elements.filter((e) => e && TYPES.includes(e.type) && typeof e.id === 'string' && typeof e.libelle === 'string');
  return {
    elements: valides.filter((e) => A_TRAITER.includes(e.statut)),
    ecartes: valides.filter((e) => e.statut === 'ecarte'),
    tronque: data.tronque === true,
  };
}

const statutHttp = (e) => (e && e.response ? e.response.status : 0);

function codeEcart(e) {
  const s = statutHttp(e);
  if (s === 409) return e.response.data && e.response.data.code === 'trop_d_ecarts' ? 'trop_d_ecarts' : 'deja_ecarte';
  if (s === 404) return 'introuvable';
  if (s === 429) return 'limite';
  if (s === 400) return 'raison';
  return 'erreur';
}

async function chercherRef(caseId, element) {
  const evenement = element.type === 'evenement';
  const q = evenement ? `evt:${element.id}` : element.libelle.slice(0, 128);
  if (!evenement && q.length < 2) return null;
  try {
    const { data } = await reportsAPI.candidatsSource(caseId, { type: element.type, q, limite: LIMITE_CANDIDATS });
    const items = data && Array.isArray(data.items) ? data.items : [];
    const trouve = items.find((i) => i && refValide(i.ref) && i.ref.t === element.type && i.ref.id === element.id);
    return trouve ? { ref: trouve.ref, libelle: typeof trouve.libelle === 'string' ? trouve.libelle : '', ts: typeof trouve.ts === 'string' ? trouve.ts : null } : null;
  } catch {
    return null;
  }
}

function positionSure(ed, pos) {
  if (!ed.state.schema.marks[NOM_SOURCE]) return false;
  const $pos = ed.state.doc.resolve(pos);
  return $pos.parent.isTextblock && $pos.parent.type.name !== 'codeBlock' && !$pos.marks().some((m) => m.type.name === 'code');
}

function trouverOccurrence(editeurs, element) {
  const aiguille = element.libelle.toLowerCase();
  if (!aiguille) return null;
  const cles = SECTIONS_EDITEUR.filter((c) => editeurs[c]);
  for (let i = 0; i < cles.length; i += 1) {
    const ed = editeurs[cles[i]];
    if (!ed || ed.isDestroyed || !ed.isEditable) continue;
    const plages = plagesSource(ed.state.doc);
    let trouve = null;
    ed.state.doc.descendants((noeud, debut) => {
      if (trouve) return false;
      if (!noeud.isText) return true;
      const texte = noeud.text.toLowerCase();
      let depart = 0;
      while (depart <= texte.length - aiguille.length) {
        const k = texte.indexOf(aiguille, depart);
        if (k < 0) break;
        const from = debut + k;
        const to = from + aiguille.length;
        const couvre = plages.some((p) => p.from < to && from < p.to && p.refs.some((r) => r.t === element.type && r.id === element.id));
        if (!couvre) {
          trouve = { ed, from, to, plages };
          break;
        }
        depart = k + aiguille.length;
      }
      return !trouve;
    });
    if (trouve) return trouve;
  }
  return null;
}

export default function useCouverture({ caseId, actif, editeurs, aller }) {
  const [etat, setEtat] = useState(REPOS);
  const [version, setVersion] = useState(0);
  const derniere = useRef(null);
  const editeursRef = useRef(editeurs);
  editeursRef.current = editeurs;
  const allerRef = useRef(aller);
  allerRef.current = aller;

  useEffect(() => {
    if (!actif || !caseId) {
      setEtat((p) => (p.statut === 'repos' ? p : REPOS));
      return undefined;
    }
    const ctrl = new AbortController();
    setEtat((p) => (p.statut === 'ok' || p.statut === 'vide' ? p : { ...REPOS, statut: 'chargement' }));
    (async () => {
      try {
        const { data } = await reportsAPI.couverture(caseId, { signal: ctrl.signal });
        if (ctrl.signal.aborted) return;
        const lu = lire(data);
        if (!lu) { setEtat({ ...REPOS, statut: 'erreur' }); return; }
        setEtat({ ...lu, statut: lu.elements.length || lu.ecartes.length ? 'ok' : 'vide' });
      } catch (e) {
        if (ctrl.signal.aborted) return;
        setEtat({ ...REPOS, statut: 'erreur', delai: statutHttp(e) === 503 });
      }
    })();
    return () => ctrl.abort();
  }, [caseId, actif, version]);

  useEffect(() => {
    const instances = Object.entries(editeurs || {}).filter(([, ed]) => ed && !ed.isDestroyed);
    const ecouteurs = instances.map(([cle, ed]) => {
      const f = () => { derniere.current = cle; };
      ed.on('focus', f);
      return [ed, f];
    });
    return () => {
      ecouteurs.forEach(([ed, f]) => { if (!ed.isDestroyed) ed.off('focus', f); });
    };
  }, [editeurs]);

  const recharger = useCallback(() => setVersion((v) => v + 1), []);

  const ecarter = useCallback(async (element, raison) => {
    const invalide = validerRaison(raison);
    if (invalide) return { ok: false, code: `raison_${invalide}` };
    try {
      await reportsAPI.ecarterCouverture(caseId, { type: element.type, id: element.id, raison });
      recharger();
      return { ok: true };
    } catch (e) {
      const code = codeEcart(e);
      if (code === 'deja_ecarte' || code === 'introuvable') recharger();
      return { ok: false, code };
    }
  }, [caseId, recharger]);

  const retirer = useCallback(async (element) => {
    try {
      await reportsAPI.retirerEcart(caseId, element.type, element.id);
      recharger();
      return { ok: true };
    } catch (e) {
      const s = statutHttp(e);
      if (s === 404) {
        recharger();
        return { ok: false, code: 'introuvable' };
      }
      return { ok: false, code: s === 429 ? 'limite' : 'erreur' };
    }
  }, [caseId, recharger]);

  const inserer = useCallback(async (element) => {
    const eds = editeursRef.current || {};
    const cle = derniere.current && eds[derniere.current] && !eds[derniere.current].isDestroyed ? derniere.current : SECTIONS_EDITEUR.find((c) => eds[c] && !eds[c].isDestroyed && eds[c].isEditable);
    if (!cle) return { ok: false, code: 'editeur_indisponible' };
    const trouve = await chercherRef(caseId, element);
    if (!trouve || !liensValides({ refs: [trouve.ref] })) return { ok: false, code: 'source_introuvable' };
    const aGauche = allerRef.current ? allerRef.current(cle) : null;
    const ed = aGauche && !aGauche.isDestroyed ? aGauche : eds[cle];
    if (!ed || ed.isDestroyed || !ed.isEditable) return { ok: false, code: 'editeur_indisponible' };
    const type = ed.state.schema.marks[NOM_SOURCE];
    const pos = ed.state.selection.to;
    if (!type || !positionSure(ed, pos)) return { ok: false, code: 'position_invalide' };
    const nom = element.libelle || trouve.libelle;
    const heure = horodatageUtc(element.ts || trouve.ts || '');
    const texte = heure ? `${heure} ${nom}` : nom;
    if (!texte) return { ok: false, code: 'source_introuvable' };
    const tr = ed.state.tr.insertText(texte, pos);
    tr.addMark(pos, pos + texte.length, type.create({ refs: [trouve.ref] }));
    ed.view.dispatch(tr);
    return { ok: true };
  }, [caseId]);

  const relier = useCallback(async (element) => {
    const occurrence = trouverOccurrence(editeursRef.current || {}, element);
    if (!occurrence) return { ok: false, code: 'occurrence_introuvable' };
    const trouve = await chercherRef(caseId, element);
    if (!trouve) return { ok: false, code: 'source_introuvable' };
    const { ed, from, to, plages } = occurrence;
    if (ed.isDestroyed) return { ok: false, code: 'editeur_indisponible' };
    const plage = plages.find((p) => p.from < to && from < p.to);
    const ok = plage ? ajouterRefs(ed, plage, [trouve.ref]) : poserSource(ed, from, to, [trouve.ref]);
    return ok ? { ok: true } : { ok: false, code: plage ? 'liens_max' : 'position_invalide' };
  }, [caseId]);

  return useMemo(() => ({
    statut: etat.statut,
    elements: etat.elements,
    ecartes: etat.ecartes,
    tronque: etat.tronque,
    delai: etat.delai,
    recharger,
    ecarter,
    retirer,
    inserer,
    relier,
  }), [etat, recharger, ecarter, retirer, inserer, relier]);
}
