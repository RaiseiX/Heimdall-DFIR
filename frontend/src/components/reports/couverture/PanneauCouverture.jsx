import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { horodatageUtc } from '../collab/lienSource';
import { RAISON_MAX, validerRaison } from './useCouverture';
import './couverture.css';

const cleElement = (e) => `${e.type}:${e.id}`;

function Ligne({ element, ecarteOuvert, onInserer, onRelier, onOuvrirEcart, k }) {
  const [erreur, setErreur] = useState(null);
  const [occupe, setOccupe] = useState(false);
  const lien = element.statut === 'cite_sans_lien';
  const heure = horodatageUtc(element.ts || '');
  let etat = '';
  if (lien) etat = k('cite_sans_lien');
  else if (element.type === 'preuve') etat = k('jamais_citee');
  else if (element.type === 'ioc') etat = k('jamais_cite');
  const agir = async () => {
    setOccupe(true);
    setErreur(null);
    const r = await (lien ? onRelier : onInserer)(element);
    setOccupe(false);
    if (r && !r.ok) setErreur(r.code);
  };
  return (
    <li className="fl-couverture-ligne" data-couverture-ligne={cleElement(element)}>
      <span className="fl-couverture-libelle">{`${k(`type_${element.type}`)} · ${element.libelle || element.id}`}</span>
      {heure ? <span className="fl-couverture-mono">{heure}</span> : <span className="fl-couverture-etat">{etat}</span>}
      {element.ecart_perime && <span className="fl-couverture-perime">{k('ecart_perime')}</span>}
      <button type="button" className="fl-redac-action" disabled={occupe} onClick={agir}>{lien ? k('relier') : k('inserer')}</button>
      <button type="button" className="fl-redac-action" aria-expanded={ecarteOuvert ? 'true' : 'false'} onClick={() => onOuvrirEcart(element)}>{k('ecarter')}</button>
      {erreur && <p className="fl-couverture-erreur" role="alert">{k(`err_${erreur}`)}</p>}
    </li>
  );
}

function FormulaireEcart({ element, onEcarter, onFermer, k }) {
  const id = useId();
  const [raison, setRaison] = useState('');
  const [erreur, setErreur] = useState(null);
  const [occupe, setOccupe] = useState(false);
  const invalide = validerRaison(raison);
  const afficheInvalide = raison.length > 0 && invalide;
  const nom = `${k(`type_${element.type}`)} · ${element.libelle || element.id}`;
  const envoyer = async () => {
    if (invalide) return;
    setOccupe(true);
    setErreur(null);
    const r = await onEcarter(element, raison);
    setOccupe(false);
    if (r && r.ok) onFermer();
    else if (r) setErreur(r.code);
  };
  return (
    <div className="fl-couverture-ecart" data-couverture-ecart={cleElement(element)}>
      <label className="fl-couverture-raison-label" htmlFor={`${id}-raison`}>{k('raison_label', { element: nom })}</label>
      <textarea
        id={`${id}-raison`}
        className="fl-couverture-champ"
        rows={2}
        maxLength={RAISON_MAX + 50}
        autoFocus
        value={raison}
        aria-invalid={afficheInvalide ? 'true' : 'false'}
        onChange={(e) => { setRaison(e.target.value); setErreur(null); }}
      />
      {afficheInvalide && <p className="fl-couverture-erreur" role="alert">{k(`raison_${invalide}`)}</p>}
      {erreur && <p className="fl-couverture-erreur" role="alert">{k(`err_${erreur}`)}</p>}
      <div className="fl-couverture-pied">
        <span className="fl-couverture-compteur">{k('compteur', { count: raison.length })}</span>
        <span className="fl-couverture-actions">
          <button type="button" className="fl-redac-action" onClick={onFermer}>{k('annuler')}</button>
          <button type="button" className="fl-redac-action fl-redac-action-primaire" disabled={Boolean(invalide) || occupe} onClick={envoyer}>{k('confirmer')}</button>
        </span>
      </div>
    </div>
  );
}

function LigneEcartee({ element, onRetirer, k }) {
  const [erreur, setErreur] = useState(null);
  const ecart = element.ecart || {};
  const date = horodatageUtc(ecart.le || '');
  const detail = [ecart.par, date].filter(Boolean).join(' · ');
  const retirer = async () => {
    setErreur(null);
    const r = await onRetirer(element);
    if (r && !r.ok) setErreur(r.code);
  };
  return (
    <li className="fl-couverture-ligne fl-couverture-ligne-ecartee" data-couverture-ecartee={cleElement(element)}>
      <span className="fl-couverture-libelle">{`${k(`type_${element.type}`)} · ${element.libelle || element.id}`}</span>
      <button type="button" className="fl-redac-action" onClick={retirer}>{k('retirer')}</button>
      {ecart.raison && <p className="fl-couverture-raison">{ecart.raison}</p>}
      {detail && <p className="fl-couverture-detail">{detail}</p>}
      {erreur && <p className="fl-couverture-erreur" role="alert">{k(`err_${erreur}`)}</p>}
    </li>
  );
}

export default function PanneauCouverture({
  actif, statut, elements, ecartes, tronque, delai = false, onRecharger, onInserer, onRelier, onEcarter, onRetirer,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.couverture.${cle}`, o);
  const [ouvert, setOuvert] = useState(null);
  const [montrerEcartes, setMontrerEcartes] = useState(false);
  const cleOuverte = ouvert ? cleElement(ouvert) : null;
  const ouvertEncore = cleOuverte && elements.some((e) => cleElement(e) === cleOuverte);
  const afficherListe = actif && (statut === 'ok' || statut === 'vide');
  return (
    <div className="fl-couverture" data-couverture-panneau>
      {!actif && <p className="fl-couverture-note" role="status">{k('indisponible')}</p>}
      {actif && statut === 'chargement' && <p className="fl-couverture-note" role="status">{k('chargement')}</p>}
      {actif && statut === 'erreur' && (
        <div className="fl-couverture-note">
          <p className="fl-couverture-erreur" role="alert">{k(delai ? 'erreur_delai' : 'erreur')}</p>
          <button type="button" className="fl-redac-action" onClick={onRecharger}>{k('reessayer')}</button>
        </div>
      )}
      {afficherListe && (
        <>
          <div className="fl-couverture-entete">
            <h3 className="fl-couverture-titre">{k('non_couverts', { count: elements.length })}</h3>
            <button type="button" className="fl-redac-action" onClick={onRecharger}>{k('actualiser')}</button>
          </div>
          <p className="fl-couverture-note">{k('aide')}</p>
          {statut === 'vide' && <p className="fl-couverture-note" role="status">{k('vide')}</p>}
          {tronque && <p className="fl-couverture-note" role="status">{k('tronque')}</p>}
          {elements.length > 0 && (
            <ul className="fl-couverture-liste">
              {elements.map((e) => (
                <Ligne
                  key={cleElement(e)}
                  element={e}
                  ecarteOuvert={cleOuverte === cleElement(e)}
                  onInserer={onInserer}
                  onRelier={onRelier}
                  onOuvrirEcart={setOuvert}
                  k={k}
                />
              ))}
            </ul>
          )}
          {ouvertEncore && <FormulaireEcart key={cleOuverte} element={ouvert} onEcarter={onEcarter} onFermer={() => setOuvert(null)} k={k} />}
          {ecartes.length > 0 && (
            <div className="fl-couverture-ecartes">
              <div className="fl-couverture-pied">
                <span>{k('ecartes', { count: ecartes.length })}</span>
                <button type="button" className="fl-redac-action" aria-expanded={montrerEcartes ? 'true' : 'false'} onClick={() => setMontrerEcartes((v) => !v)}>
                  {montrerEcartes ? k('masquer') : k('afficher')}
                </button>
              </div>
              {montrerEcartes && (
                <ul className="fl-couverture-liste">
                  {ecartes.map((e) => <LigneEcartee key={cleElement(e)} element={e} onRetirer={onRetirer} k={k} />)}
                </ul>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
