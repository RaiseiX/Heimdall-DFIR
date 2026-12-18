import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { SECTIONS_EDITEUR } from '../editor/sections';
import { analyser, contexteDepuisDoc } from './moteur';
import { REGLES } from './regles';
import { poserRelecture } from './extensionRelecture';

export const DELAI_RELECTURE_MS = 400;
export const IGNOREES_MAX = 1000;
export const CLE_LANGUE = 'relecture_langue';
export const RACINE_IGNOREES = 'relecture_ignorees';
export const LANGUES_RELECTURE = ['fr', 'en'];

const signature = (liste) => liste.map((r) => `${r.empreinte}@${r.de}-${r.a}`).join('|');

function lire(doc) {
  if (!doc) return { langue: null, ignorees: new Set() };
  const langue = doc.getMap('meta').get(CLE_LANGUE);
  return {
    langue: LANGUES_RELECTURE.includes(langue) ? langue : null,
    ignorees: new Set(doc.getMap(RACINE_IGNOREES).keys()),
  };
}

export default function useRelecture({ doc, editeurs, actif, visible, aller }) {
  const { i18n } = useTranslation();
  const parDefaut = String(i18n.language || '').toLowerCase().startsWith('en') ? 'en' : 'fr';
  const [partage, setPartage] = useState(() => lire(doc));
  const [remarques, setRemarques] = useState([]);
  const [choisie, setChoisie] = useState(null);
  const minuteur = useRef(null);
  const dernier = useRef('');
  const langue = partage.langue || parDefaut;

  useEffect(() => {
    setPartage(lire(doc));
    if (!doc) return undefined;
    const maj = () => setPartage(lire(doc));
    const meta = doc.getMap('meta');
    const ignorees = doc.getMap(RACINE_IGNOREES);
    meta.observe(maj);
    ignorees.observe(maj);
    return () => {
      meta.unobserve(maj);
      ignorees.unobserve(maj);
    };
  }, [doc]);

  const calculer = useCallback(() => {
    if (!actif) {
      dernier.current = '';
      setRemarques((prec) => (prec.length ? [] : prec));
      return;
    }
    const contextes = [];
    SECTIONS_EDITEUR.forEach((cle) => {
      const ed = editeurs[cle];
      if (!ed || ed.isDestroyed) return;
      contextes.push(contexteDepuisDoc(ed.state.doc, { section: cle, langue }));
    });
    const suivantes = analyser(REGLES, contextes);
    const sig = signature(suivantes);
    if (sig === dernier.current) return;
    dernier.current = sig;
    setRemarques(suivantes);
  }, [actif, editeurs, langue]);

  useEffect(() => {
    dernier.current = '';
    calculer();
  }, [calculer]);

  useEffect(() => {
    if (!actif) return undefined;
    const planifier = () => {
      clearTimeout(minuteur.current);
      minuteur.current = setTimeout(calculer, DELAI_RELECTURE_MS);
    };
    const instances = Object.values(editeurs).filter((ed) => ed && !ed.isDestroyed);
    instances.forEach((ed) => ed.on('update', planifier));
    return () => {
      clearTimeout(minuteur.current);
      instances.forEach((ed) => { if (!ed.isDestroyed) ed.off('update', planifier); });
    };
  }, [actif, editeurs, calculer]);

  const actives = useMemo(() => remarques.filter((r) => !partage.ignorees.has(r.empreinte)), [remarques, partage.ignorees]);
  const ignoreesPresentes = useMemo(() => remarques.filter((r) => partage.ignorees.has(r.empreinte)), [remarques, partage.ignorees]);

  useEffect(() => {
    Object.entries(editeurs).forEach(([cle, ed]) => {
      const liste = visible && actif ? actives.filter((r) => r.section === cle) : [];
      poserRelecture(ed, liste, choisie);
    });
  }, [editeurs, actives, visible, actif, choisie]);

  useEffect(() => {
    if (choisie && !actives.some((r) => r.empreinte === choisie)) setChoisie(null);
  }, [actives, choisie]);

  const definirLangue = useCallback((valeur) => {
    if (!doc || !LANGUES_RELECTURE.includes(valeur)) return;
    doc.getMap('meta').set(CLE_LANGUE, valeur);
  }, [doc]);

  const ignorer = useCallback((empreinte) => {
    if (!doc) return;
    const map = doc.getMap(RACINE_IGNOREES);
    doc.transact(() => {
      if (map.size >= IGNOREES_MAX) {
        const courantes = new Set(remarques.map((r) => r.empreinte));
        Array.from(map.keys()).forEach((cle) => { if (!courantes.has(cle)) map.delete(cle); });
      }
      if (map.size < IGNOREES_MAX) map.set(empreinte, true);
    });
  }, [doc, remarques]);

  const reactiver = useCallback((empreinte) => {
    if (!doc) return;
    doc.getMap(RACINE_IGNOREES).delete(empreinte);
  }, [doc]);

  const selectionner = useCallback((remarque) => {
    setChoisie(remarque.empreinte);
    const ed = aller ? aller(remarque.section) : editeurs[remarque.section];
    if (!ed || ed.isDestroyed) return;
    ed.chain().focus().setTextSelection({ from: remarque.de, to: remarque.a }).scrollIntoView().run();
  }, [aller, editeurs]);

  return {
    langue, actives, ignoreesPresentes, choisie, definirLangue, ignorer, reactiver, selectionner,
  };
}
