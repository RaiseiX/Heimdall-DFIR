import { useCallback, useEffect, useState } from 'react';

export const CLES_MISE_EN_PAGE = ['table_matieres', 'liste_figures', 'titres_numerotes'];

const AUCUN = { table_matieres: false, liste_figures: false, titres_numerotes: false };

function lire(doc) {
  if (!doc) return AUCUN;
  const meta = doc.getMap('meta');
  return {
    table_matieres: meta.get('table_matieres') === true,
    liste_figures: meta.get('liste_figures') === true,
    titres_numerotes: meta.get('titres_numerotes') === true,
  };
}

const memes = (a, b) => CLES_MISE_EN_PAGE.every((cle) => a[cle] === b[cle]);

export default function useMiseEnPage(doc) {
  const [reglages, setReglages] = useState(() => lire(doc));

  useEffect(() => {
    setReglages(lire(doc));
    if (!doc) return undefined;
    const meta = doc.getMap('meta');
    const maj = () => setReglages((prec) => {
      const suivant = lire(doc);
      return memes(prec, suivant) ? prec : suivant;
    });
    meta.observe(maj);
    return () => meta.unobserve(maj);
  }, [doc]);

  const definir = useCallback((cle, valeur) => {
    if (!doc || !CLES_MISE_EN_PAGE.includes(cle)) return;
    const meta = doc.getMap('meta');
    doc.transact(() => {
      if (valeur === true) meta.set(cle, true);
      else if (meta.has(cle)) meta.delete(cle);
    });
  }, [doc]);

  return { reglages, definir };
}
