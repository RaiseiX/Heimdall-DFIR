import { useEffect, useMemo, useRef, useState } from 'react';
import { reportsAPI } from '../../utils/api';

export const KIND_MENTION_RAPPORT = 'report_commentaire_mention';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const minuscule = (v) => (typeof v === 'string' ? v.toLowerCase() : '');

export function auteurMention(n) {
  const p = n && n.payload;
  if (!p || typeof p !== 'object' || p.kind !== KIND_MENTION_RAPPORT) return null;
  const auteurId = p.params && typeof p.params === 'object' ? p.params.auteurId : null;
  if (typeof auteurId !== 'string' || !UUID.test(auteurId)) return null;
  if (typeof n.case_id !== 'string' || n.case_id === '') return null;
  return { caseId: n.case_id, auteurId: minuscule(auteurId) };
}

const IDS_MAX = 50;

export default function useNomsMention(items) {
  const [noms, setNoms] = useState(() => new Map());
  const demandes = useMemo(() => {
    const parDossier = new Map();
    (Array.isArray(items) ? items : []).forEach((n) => {
      const m = auteurMention(n);
      if (!m) return;
      if (!parDossier.has(m.caseId)) parDossier.set(m.caseId, new Set());
      parDossier.get(m.caseId).add(m.auteurId);
    });
    return [...parDossier.entries()]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([caseId, ids]) => [caseId, [...ids].sort()]);
  }, [items]);
  const cle = demandes.map(([d, ids]) => `${d}:${ids.join(',')}`).join('|');
  const demandees = useRef(new Set());
  const acquises = useRef(new Set());

  useEffect(() => {
    if (demandes.length === 0 || !reportsAPI || typeof reportsAPI.personnesCommentaires !== 'function') return undefined;
    let actif = true;
    const lancees = [];
    demandes.forEach(([d, ids]) => {
      const aCharger = ids.filter((id) => !demandees.current.has(`${d}:${id}`));
      if (aCharger.length === 0) return;
      aCharger.forEach((id) => { demandees.current.add(`${d}:${id}`); lancees.push(`${d}:${id}`); });
      (async () => {
        for (let i = 0; i < aCharger.length; i += IDS_MAX) {
          try {
            const { data } = await reportsAPI.personnesCommentaires(d, { ids: aCharger.slice(i, i + IDS_MAX) });
            if (!actif) return;
            aCharger.slice(i, i + IDS_MAX).forEach((id) => acquises.current.add(`${d}:${id}`));
            const personnes = data && Array.isArray(data.personnes) ? data.personnes : [];
            setNoms((precedent) => {
              const suivant = new Map(precedent);
              personnes.forEach((p) => {
                if (p && typeof p.id === 'string' && typeof p.nom === 'string' && p.nom.trim() !== '') suivant.set(`${d}:${minuscule(p.id)}`, p.nom);
              });
              return suivant;
            });
          } catch {
            aCharger.slice(i, i + IDS_MAX).forEach((id) => acquises.current.add(`${d}:${id}`));
            return;
          }
        }
      })();
    });
    return () => {
      actif = false;
      lancees.forEach((c) => { if (!acquises.current.has(c)) demandees.current.delete(c); });
    };
  }, [cle]);

  return noms;
}
