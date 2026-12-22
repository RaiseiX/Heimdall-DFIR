import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { releverAnalyse } from './contenuAnalyse';
import ErreurAnalyse from './ErreurAnalyse';
import './blocs.css';
import './analyses.css';

export const CONSTATS_MAX = 50;
export const LIBELLE_MAX = 200;
const NOTES = ['1', '2', '3', '4', '5'];
const FOCALISABLES = 'button:not(:disabled), input:not(:disabled), select:not(:disabled)';
const CONTROLES = new RegExp(
  '[\\u0000-\\u001F\\u007F-\\u009F\\u00AD\\u034F\\u061C\\u115F\\u1160\\u17B4\\u17B5\\u180B-\\u180E\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u206F\\u3164\\uFEFF\\uFFA0\\uFFF9-\\uFFFC\\uD800-\\uDFFF\\u{E0000}-\\u{E007F}]',
  'u',
);

let compteur = 0;
const nouvelleLigne = (v = {}) => {
  compteur += 1;
  return { id: compteur, libelle: v.libelle || '', gravite: v.gravite ? String(v.gravite) : '', impact: v.impact ? String(v.impact) : '' };
};

export function validerLigne(l) {
  const e = {};
  const libelle = l.libelle.trim();
  if (libelle === '') e.libelle = 'libelle_vide';
  else if (libelle.length > LIBELLE_MAX) e.libelle = 'libelle_long';
  else if (CONTROLES.test(libelle)) e.libelle = 'libelle_controle';
  if (!NOTES.includes(l.gravite)) e.gravite = 'gravite';
  if (!NOTES.includes(l.impact)) e.impact = 'impact';
  return e;
}

export default function DialogueMatrice({ caseId, initial = null, onValider, onFermer }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.analyses.${cle}`, o);
  const id = useId();
  const ref = useRef(null);
  const precedent = useRef(null);
  const aFocaliser = useRef(null);
  const annulation = useRef(null);
  const [lignes, setLignes] = useState(() => (Array.isArray(initial) && initial.length > 0 ? initial.slice(0, CONSTATS_MAX).map(nouvelleLigne) : [nouvelleLigne()]));
  const [erreurs, setErreurs] = useState({});
  const [occupe, setOccupe] = useState(false);
  const [erreurServeur, setErreurServeur] = useState(null);
  const titreId = `${id}-titre`;
  const champId = (ligne, nom) => `${id}-${ligne}-${nom}`;
  const edition = Array.isArray(initial) && initial.length > 0;

  useLayoutEffect(() => {
    precedent.current = document.activeElement;
    const premier = ref.current && ref.current.querySelector('[data-champ="libelle"]');
    if (premier) premier.focus({ preventScroll: true });
    return () => {
      const el = precedent.current;
      if (el && el.isConnected && typeof el.focus === 'function') el.focus({ preventScroll: true });
    };
  }, []);

  useLayoutEffect(() => {
    if (aFocaliser.current) {
      const el = document.getElementById(aFocaliser.current);
      aFocaliser.current = null;
      if (el) el.focus({ preventScroll: true });
    }
  });

  useEffect(() => () => { if (annulation.current) annulation.current.abort(); }, []);

  useEffect(() => {
    const surTouche = (e) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      onFermer();
    };
    document.addEventListener('keydown', surTouche, true);
    return () => document.removeEventListener('keydown', surTouche, true);
  }, [onFermer]);

  const modifier = (ligne, nom, valeur) => {
    setLignes((l) => l.map((x) => (x.id === ligne ? { ...x, [nom]: valeur } : x)));
    setErreurs((e) => {
      if (!e[ligne] || !e[ligne][nom]) return e;
      return { ...e, [ligne]: Object.fromEntries(Object.entries(e[ligne]).filter(([c]) => c !== nom)) };
    });
    setErreurServeur(null);
  };

  const ajouter = () => {
    if (lignes.length >= CONSTATS_MAX) return;
    const l = nouvelleLigne();
    aFocaliser.current = champId(l.id, 'libelle');
    setLignes((x) => [...x, l]);
  };

  const retirer = (ligne) => {
    if (lignes.length <= 1) return;
    const i = lignes.findIndex((x) => x.id === ligne);
    const voisin = lignes[i + 1] || lignes[i - 1];
    aFocaliser.current = champId(voisin.id, 'libelle');
    setLignes((x) => x.filter((y) => y.id !== ligne));
    setErreurs((e) => {
      return Object.fromEntries(Object.entries(e).filter(([c]) => Number(c) !== ligne));
    });
  };

  const envoyer = async (e) => {
    if (e) e.preventDefault();
    if (occupe) return;
    const trouvees = {};
    let premier = null;
    for (const l of lignes) {
      const err = validerLigne(l);
      if (Object.keys(err).length > 0) {
        trouvees[l.id] = err;
        if (!premier) premier = champId(l.id, err.libelle ? 'libelle' : err.gravite ? 'gravite' : 'impact');
      }
    }
    setErreurs(trouvees);
    if (premier) {
      aFocaliser.current = premier;
      setErreurServeur(null);
      return;
    }
    const constats = lignes.map((l) => ({ libelle: l.libelle.trim(), gravite: Number(l.gravite), impact: Number(l.impact) }));
    setOccupe(true);
    setErreurServeur(null);
    annulation.current = new AbortController();
    try {
      const attrs = await releverAnalyse(caseId, 'matrice_risque', { constats }, annulation.current.signal);
      onValider(attrs);
    } catch (erreur) {
      if (annulation.current && annulation.current.signal.aborted) return;
      setErreurServeur(erreur);
      setOccupe(false);
    }
  };

  const surTouche = (e) => {
    if (e.key !== 'Tab') return;
    const liste = [...ref.current.querySelectorAll(FOCALISABLES)];
    if (liste.length === 0) return;
    const premier = liste[0];
    const dernier = liste[liste.length - 1];
    if (e.shiftKey && document.activeElement === premier) {
      e.preventDefault();
      dernier.focus();
    } else if (!e.shiftKey && document.activeElement === dernier) {
      e.preventDefault();
      premier.focus();
    }
  };

  const nombreErreurs = Object.values(erreurs).reduce((n, e) => n + Object.keys(e).length, 0);
  const plein = lignes.length >= CONSTATS_MAX;

  return (
    <form className="fl-bloc-dialogue fl-an-dialogue" role="dialog" aria-modal="true" aria-labelledby={titreId} ref={ref} onKeyDown={surTouche} onSubmit={envoyer} noValidate>
      <div className="fl-bloc-dialogue-entete">
        <h2 className="fl-bloc-dialogue-titre" id={titreId}>{edition ? k('matrice_titre_modifier') : k('type_matrice_risque')}</h2>
        <button type="button" className="fl-redac-action" onClick={onFermer}>{k('fermer')}</button>
      </div>
      <p className="fl-bloc-dialogue-pied">{k('matrice_aide')}</p>
      <div className="fl-an-saisie" role="group" aria-label={k('matrice_constats')}>
        <div className="fl-an-saisie-ligne fl-an-saisie-entete" aria-hidden="true">
          <span>{k('col_constat')}</span>
          <span>{k('gravite')}</span>
          <span>{k('impact')}</span>
          <span />
        </div>
        {lignes.map((l, i) => {
          const err = erreurs[l.id] || {};
          const n = i + 1;
          return (
            <div key={l.id} className="fl-an-saisie-ligne">
              <div className="fl-an-champ">
                <input
                  id={champId(l.id, 'libelle')}
                  data-champ="libelle"
                  type="text"
                  className="fl-bloc-dialogue-champ"
                  aria-label={k('champ_libelle', { n })}
                  aria-invalid={err.libelle ? 'true' : undefined}
                  aria-describedby={err.libelle ? champId(l.id, 'libelle-err') : undefined}
                  maxLength={LIBELLE_MAX}
                  autoComplete="off"
                  value={l.libelle}
                  onChange={(e) => modifier(l.id, 'libelle', e.target.value)}
                />
                {err.libelle && <span className="fl-an-champ-erreur" id={champId(l.id, 'libelle-err')}>{k(`err_${err.libelle}`, { max: LIBELLE_MAX })}</span>}
              </div>
              {['gravite', 'impact'].map((nom) => (
                <div key={nom} className="fl-an-champ">
                  <select
                    id={champId(l.id, nom)}
                    data-champ={nom}
                    className="fl-bloc-dialogue-champ"
                    aria-label={k(`champ_${nom}`, { n })}
                    aria-invalid={err[nom] ? 'true' : undefined}
                    aria-describedby={err[nom] ? champId(l.id, `${nom}-err`) : undefined}
                    value={l[nom]}
                    onChange={(e) => modifier(l.id, nom, e.target.value)}
                  >
                    <option value="">{k('choisir')}</option>
                    {NOTES.map((v) => <option key={v} value={v}>{v}</option>)}
                  </select>
                  {err[nom] && <span className="fl-an-champ-erreur" id={champId(l.id, `${nom}-err`)}>{k(`err_${nom}`)}</span>}
                </div>
              ))}
              <button type="button" className="fl-redac-action" aria-label={k('retirer', { n })} disabled={lignes.length <= 1 || occupe} onClick={() => retirer(l.id)}>{k('retirer_court')}</button>
            </div>
          );
        })}
      </div>
      <div className="fl-an-ajout">
        <button type="button" className="fl-redac-action" disabled={plein || occupe} onClick={ajouter}>{k('ajouter')}</button>
        <span className="fl-bloc-dialogue-pied">{plein ? k('constats_max', { max: CONSTATS_MAX }) : k('constats_compte', { count: lignes.length, max: CONSTATS_MAX })}</span>
      </div>
      {nombreErreurs > 0 && <p className="fl-bloc-dialogue-message fl-bloc-erreur" role="alert">{k('champs_a_corriger', { count: nombreErreurs })}</p>}
      <ErreurAnalyse erreur={erreurServeur} k={k} classe="fl-bloc-dialogue-message fl-bloc-erreur" />
      <div className="fl-bloc-dialogue-actions">
        <button type="button" className="fl-redac-action" onClick={onFermer}>{k('annuler')}</button>
        <button type="submit" className="fl-redac-action" disabled={occupe}>{occupe ? k('releve_en_cours') : k('relever_matrice')}</button>
      </div>
    </form>
  );
}
