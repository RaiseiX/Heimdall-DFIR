import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { modelesAPI } from './modelesAPI';

const DELAI_MS = 2000;
const ATTENTE_DEFAUT_S = 5;
const ATTENTE_MAX_S = 3600;

function lireTexte(blob) {
  if (typeof blob.text === 'function') return blob.text();
  return new Promise((resolve, reject) => {
    const lecteur = new FileReader();
    lecteur.onload = () => resolve(String(lecteur.result));
    lecteur.onerror = () => reject(lecteur.error);
    lecteur.readAsText(blob);
  });
}

async function corpsErreur(err) {
  const corps = err?.response?.data;
  if (typeof Blob !== 'undefined' && corps instanceof Blob) {
    try {
      const lu = JSON.parse(await lireTexte(corps));
      return lu && typeof lu === 'object' ? lu : {};
    } catch {
      return {};
    }
  }
  return corps && typeof corps === 'object' ? corps : {};
}

function attenteDe(err) {
  const brut = Number(err?.response?.headers?.['retry-after']);
  if (!Number.isFinite(brut) || brut < 1) return ATTENTE_DEFAUT_S;
  return Math.min(Math.ceil(brut), ATTENTE_MAX_S);
}

async function classer(err) {
  const statut = err?.response?.status;
  const corps = await corpsErreur(err);
  if (statut === 400 && corps.code === 'contenu_invalide') {
    return { cle: 'erreur_contenu', parametres: { count: Array.isArray(corps.details) ? corps.details.length : 0 } };
  }
  if (statut === 429) {
    const secondes = attenteDe(err);
    return { cle: corps.code === 'apercu_en_cours' ? 'erreur_en_cours' : 'erreur_limite', parametres: { secondes }, attente: secondes };
  }
  if (statut === 403) return { cle: 'erreur_role' };
  if (statut === 404) return { cle: 'erreur_introuvable' };
  return { cle: 'erreur_defaut' };
}

export default function ApercuPdfModele({ templateId, contenu }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`modeleEditeur.apercu_pdf.${cle}`, o);
  const [etat, setEtat] = useState({ statut: 'chargement', url: null, erreur: null, attente: false });
  const signature = JSON.stringify(contenu);
  const contenuRef = useRef(contenu);
  contenuRef.current = contenu;
  const enVol = useRef(false);
  const enAttente = useRef(false);
  const vivant = useRef(true);
  const urlCourante = useRef(null);
  const minuteur = useRef(null);
  const minuteurAttente = useRef(null);
  const bloque = useRef(false);

  const lancer = useCallback(async () => {
    if (!vivant.current || bloque.current) return;
    if (enVol.current) { enAttente.current = true; return; }
    enVol.current = true;
    enAttente.current = false;
    setEtat((e) => ({ ...e, statut: e.url ? 'maj' : 'chargement', erreur: null }));
    let resultat;
    try {
      const reponse = await modelesAPI.apercu(templateId, contenuRef.current);
      resultat = reponse && reponse.data ? { blob: reponse.data } : { erreur: { cle: 'erreur_defaut' } };
    } catch (err) {
      resultat = { erreur: await classer(err) };
    }
    enVol.current = false;
    if (!vivant.current) return;
    if (resultat.blob) {
      const url = window.URL.createObjectURL(new Blob([resultat.blob], { type: 'application/pdf' }));
      if (urlCourante.current) window.URL.revokeObjectURL(urlCourante.current);
      urlCourante.current = url;
      setEtat({ statut: 'pret', url, erreur: null, attente: false });
    } else {
      const { erreur } = resultat;
      setEtat((e) => ({ statut: 'erreur', url: e.url, erreur, attente: Boolean(erreur.attente) }));
      if (erreur.attente) {
        bloque.current = true;
        clearTimeout(minuteurAttente.current);
        minuteurAttente.current = setTimeout(() => {
          bloque.current = false;
          if (vivant.current) setEtat((e) => ({ ...e, attente: false }));
        }, erreur.attente * 1000);
        return;
      }
    }
    if (enAttente.current) lancer();
  }, [templateId]);

  useEffect(() => {
    vivant.current = true;
    return () => {
      vivant.current = false;
      clearTimeout(minuteur.current);
      clearTimeout(minuteurAttente.current);
      if (urlCourante.current) {
        window.URL.revokeObjectURL(urlCourante.current);
        urlCourante.current = null;
      }
    };
  }, []);

  const premier = useRef(true);
  useEffect(() => {
    clearTimeout(minuteur.current);
    if (premier.current) {
      premier.current = false;
      lancer();
      return undefined;
    }
    minuteur.current = setTimeout(lancer, DELAI_MS);
    return () => clearTimeout(minuteur.current);
  }, [signature, lancer]);

  const actualiser = () => {
    clearTimeout(minuteur.current);
    lancer();
  };

  return (
    <div className="fl-mod-apercu-pdf">
      <div className="fl-mod-apercu-pdf-tete">
        <span className="fl-mod-aide">{k('donnees_fictives')}</span>
        <button type="button" className="fl-mod-action" disabled={etat.attente} onClick={actualiser}>{k('actualiser')}</button>
        {(etat.statut === 'chargement' || etat.statut === 'maj') && <span className="fl-mod-aide" role="status">{etat.statut === 'maj' ? k('mise_a_jour') : k('chargement')}</span>}
      </div>
      {etat.statut === 'erreur' && etat.erreur && (
        <p className="fl-mod-avertir fl-mod-apercu-pdf-erreur" role="alert">{k(etat.erreur.cle, etat.erreur.parametres)}</p>
      )}
      {etat.url && <iframe className="fl-mod-apercu-pdf-cadre" title={k('titre')} src={etat.url} />}
    </div>
  );
}
