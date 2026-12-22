import { useEffect, useMemo, useState } from 'react';
import { mitreAPI, notebookAPI } from '../../../utils/api';
import { decouperEntrees } from '../reportWriting';
import { empreinteAbregee } from '../collab/lienSource';
import { useRechercheMentions } from './useRechercheMentions';
import { useCandidatsSource } from './useCandidatsSource';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LIMITE = 50;
const TITRE_MAX = 200;
const TEXTE_OCTETS_MAX = 8192;
const TEXTE_MIN = 20;
const encodeur = new TextEncoder();

const normaliser = (s) => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();

export function evalueEntreeCarnet({ titre, texte }) {
  if (typeof titre !== 'string' || titre.trim() === '') return 'sans_titre';
  if (titre.length > TITRE_MAX) return 'titre_long';
  if (encodeur.encode(texte).length > TEXTE_OCTETS_MAX) return 'trop_longue';
  if (texte.replace(/\s+/g, ' ').trim().length < TEXTE_MIN) return 'trop_courte';
  return null;
}

function heure(ts) {
  if (typeof ts !== 'string') return '';
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString().slice(11, 19);
}

function useChargement({ actif, caseId, charger }) {
  const [etat, setEtat] = useState({ statut: 'repos', donnees: [] });
  useEffect(() => {
    if (!actif || !caseId) {
      setEtat((precedent) => (precedent.statut === 'repos' ? precedent : { statut: 'repos', donnees: [] }));
      return undefined;
    }
    let vivant = true;
    setEtat({ statut: 'chargement', donnees: [] });
    (async () => {
      try {
        const donnees = await charger(caseId);
        if (vivant) setEtat({ statut: 'ok', donnees });
      } catch {
        if (vivant) setEtat({ statut: 'erreur', donnees: [] });
      }
    })();
    return () => { vivant = false; };
  }, [actif, caseId]);
  return etat;
}

const chargerTechniques = async (caseId) => {
  const { data } = await mitreAPI.list(caseId);
  const lignes = Array.isArray(data) ? data : [];
  return lignes.filter((l) => l && typeof l.id === 'string' && UUID.test(l.id) && typeof l.technique_id === 'string' && typeof l.technique_name === 'string');
};

const chargerCarnet = async (caseId) => {
  const { data } = await notebookAPI.get(caseId);
  return decouperEntrees(data && typeof data.content === 'string' ? data.content : '').map((e) => {
    const corps = e.titre === null ? e.texte : e.texte.split('\n').slice(1).join('\n').trim();
    return { id: e.id, titre: e.titre, texte: corps };
  });
};

export function useCandidatsBloc({ caseId, type, requete, actif = true }) {
  const q = typeof requete === 'string' ? requete.trim() : '';
  const ioc = useRechercheMentions({ caseId, requete: q, filtre: 'ioc', actif: actif && type === 'ioc' });
  const preuve = useRechercheMentions({ caseId, requete: q, filtre: 'preuve', actif: actif && type === 'preuve' });
  const evenement = useCandidatsSource({ caseId, type: 'evenement', requete: q, actif: actif && type === 'evenement' });
  const techniques = useChargement({ actif: actif && type === 'technique', caseId, charger: chargerTechniques });
  const carnet = useChargement({ actif: actif && type === 'carnet', caseId, charger: chargerCarnet });

  return useMemo(() => {
    if (!actif) return { statut: 'repos', items: [], partiel: false };
    if (type === 'ioc') {
      return {
        statut: ioc.statut,
        partiel: ioc.peutSuite,
        items: ioc.items.map((r) => ({ cle: r.id, libelle: r.libelle, detail: r.type, mono: true, demande: { type: 'ioc', ref: r.id } })),
      };
    }
    if (type === 'preuve') {
      return {
        statut: preuve.statut,
        partiel: preuve.peutSuite,
        items: preuve.items.map((r) => ({
          cle: r.id, libelle: r.libelle, detail: r.empreinte ? empreinteAbregee(r.empreinte) : '', mono: false, demande: { type: 'preuve', ref: r.id },
        })),
      };
    }
    if (type === 'evenement') {
      return {
        statut: evenement.statut,
        partiel: evenement.partiel,
        items: evenement.items.map((r) => {
          const ref = { id: r.ref.id };
          if (typeof r.ref.d === 'string') ref.d = r.ref.d;
          return { cle: `evenement:${r.ref.id}`, libelle: r.libelle, detail: heure(r.ts), mono: false, demande: { type: 'evenement', ref } };
        }),
      };
    }
    const filtre = normaliser(q);
    if (type === 'technique') {
      if (techniques.statut !== 'ok') return { statut: techniques.statut, items: [], partiel: false };
      const items = techniques.donnees
        .filter((l) => !filtre || normaliser(`${l.technique_id} ${l.technique_name} ${l.tactic}`).includes(filtre))
        .slice(0, LIMITE)
        .map((l) => ({ cle: l.id, libelle: `${l.technique_id} ${l.technique_name}`, detail: typeof l.tactic === 'string' ? l.tactic : '', mono: false, demande: { type: 'technique', ref: l.id } }));
      return { statut: items.length ? 'ok' : 'vide', items, partiel: false };
    }
    if (type === 'carnet') {
      if (carnet.statut !== 'ok') return { statut: carnet.statut, items: [], partiel: false };
      const items = carnet.donnees
        .filter((e) => !filtre || normaliser(`${e.titre || ''} ${e.texte}`).includes(filtre))
        .slice(0, LIMITE)
        .map((e) => {
          const raison = evalueEntreeCarnet(e);
          return {
            cle: e.id,
            libelle: e.titre || '',
            detail: e.texte.replace(/\s+/g, ' ').slice(0, 120),
            mono: false,
            desactive: raison !== null,
            raison,
            demande: { type: 'carnet', titre: e.titre, texte: e.texte },
          };
        });
      return { statut: items.length ? 'ok' : 'vide', items, partiel: false };
    }
    return { statut: 'repos', items: [], partiel: false };
  }, [actif, type, q, ioc, preuve, evenement, techniques, carnet]);
}

export default useCandidatsBloc;
