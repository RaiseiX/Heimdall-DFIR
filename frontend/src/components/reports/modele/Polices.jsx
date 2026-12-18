import { useEffect, useState } from 'react';
import { useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';
import { modelesAPI } from './modelesAPI';

let cache = null;

export function usePolices() {
  const [polices, setPolices] = useState(cache || []);
  useEffect(() => {
    if (cache) return undefined;
    let actif = true;
    modelesAPI.polices().then(({ data }) => {
      if (!Array.isArray(data)) return;
      cache = data;
      if (actif) setPolices(data);
    }).catch(() => {});
    return () => { actif = false; };
  }, []);
  return polices;
}

export function viderCachePolicesModele() { cache = null; }

export function ChoixPolice({ chemin, libelle, defaut }) {
  const { etat, modifier, modifiable, saisieActive } = useEditeur();
  const polices = usePolices();
  const valeur = lireChemin(etat.courant, chemin) ?? '';
  return (
    <label className="fl-mod-champ">
      <span className="fl-mod-libelle">{libelle}</span>
      <select className="fl-mod-saisie" value={valeur} disabled={!(saisieActive ?? modifiable)} onChange={(e) => modifier(chemin, e.target.value || undefined, libelle)}>
        <option value="">{defaut}</option>
        {polices.map((p) => <option key={p.cle} value={p.cle}>{p.famille}</option>)}
      </select>
    </label>
  );
}
