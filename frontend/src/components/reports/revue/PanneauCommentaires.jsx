import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { dateUtc } from './transitionRevue';
import ChampMention from './ChampMention';
import CorpsCommentaire from './CorpsCommentaire';
import usePersonnes from './usePersonnes';
import { depuisJetons, versJetons } from './mentionsPersonnes';
import './revue.css';

const minuscule = (v) => (typeof v === 'string' ? v.toLowerCase() : '');

function Saisie({ libelle, initial = '', onEnvoyer, onAnnuler, k, nomBouton, caseId, personnes }) {
  const identifiant = useId();
  const depart = useMemo(() => depuisJetons(initial, personnes.resoudre, k('personne_inconnue')), [initial, personnes.resoudre]);
  const [corps, setCorps] = useState(depart.texte);
  const [table, setTable] = useState(depart.table);
  const [touche, setTouche] = useState(false);
  const [occupe, setOccupe] = useState(false);
  const net = corps.trim();

  useEffect(() => {
    if (touche) return;
    setCorps(depart.texte);
    setTable(depart.table);
  }, [depart, touche]);

  const envoyer = async () => {
    if (net === '' || occupe) return;
    setOccupe(true);
    const ok = await onEnvoyer(versJetons(net, table));
    setOccupe(false);
    if (ok) onAnnuler();
  };
  return (
    <div className="fl-revue-saisie">
      <label htmlFor={identifiant}>{libelle}</label>
      <ChampMention
        id={identifiant}
        valeur={corps}
        onChange={(v) => { setTouche(true); setCorps(v); }}
        table={table}
        onTable={setTable}
        caseId={caseId}
        ajouter={personnes.ajouter}
        rows={3}
      />
      <span className="fl-revue-actions">
        <button type="button" className="fl-redac-action" disabled={net === '' || occupe} onClick={envoyer}>{occupe ? k('envoi') : nomBouton}</button>
        <button type="button" className="fl-redac-action" disabled={occupe} onClick={onAnnuler}>{k('annuler')}</button>
      </span>
    </div>
  );
}

function Message({ message, k, utilisateurId, onModifier, onSupprimer, enEdition, onEdition, caseId, personnes, children }) {
  const estAuteur = minuscule(utilisateurId) !== '' && minuscule(message.auteur && message.auteur.id) === minuscule(utilisateurId);
  return (
    <div className="fl-revue-message">
      <div>
        <span className="fl-revue-auteur">{message.auteur && message.auteur.nom ? message.auteur.nom : k('auteur_inconnu')}</span>
        <span className="fl-revue-quand">{dateUtc(message.created_at)}</span>
        {message.modifie && <span className="fl-revue-quand">{k('modifie')}</span>}
      </div>
      {enEdition ? (
        <Saisie libelle={k('champ')} initial={message.corps || ''} onEnvoyer={(c) => onModifier(message.id, c)} onAnnuler={() => onEdition(null)} k={k} nomBouton={k('enregistrer')} caseId={caseId} personnes={personnes} />
      ) : (
        <div className="fl-revue-corps"><CorpsCommentaire corps={message.corps || ''} resoudre={personnes.resoudre} inconnue={k('personne_inconnue')} /></div>
      )}
      {children}
      {estAuteur && !enEdition && (
        <span className="fl-revue-actions">
          <button type="button" className="fl-redac-action" onClick={() => onEdition(message.id)}>{k('modifier')}</button>
          <button type="button" className="fl-redac-action" onClick={() => onSupprimer(message.id)}>{k('supprimer')}</button>
        </span>
      )}
    </div>
  );
}

const contientMention = (c) => typeof c === 'string' && c.includes('<@');

export default function PanneauCommentaires({
  actif, statut, fils, utilisateurId, brouillon, onPublier, onAnnulerBrouillon, onVoir, onRepondre, onModifier, onResoudre, onSupprimer, onRecharger,
  caseId = null, filCible = null, visible = true,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.revue.commentaires.${cle}`, o);
  const [resolus, setResolus] = useState(false);
  const [reponse, setReponse] = useState(null);
  const [edition, setEdition] = useState(null);
  const [suppression, setSuppression] = useState(null);
  const [message, setMessage] = useState(null);
  const [cibleActive, setCibleActive] = useState(null);
  const racine = useRef(null);
  const traite = useRef(null);
  const aDesMentions = useMemo(() => fils.some((f) => contientMention(f.corps) || (f.reponses || []).some((r) => contientMention(r.corps))), [fils]);
  const zoneBrouillon = useRef(null);
  const brouillonFocalise = useRef(null);
  useEffect(() => {
    if (!brouillon) brouillonFocalise.current = null;
    if (!brouillon || !actif || brouillonFocalise.current === brouillon) return;
    const champ = zoneBrouillon.current && zoneBrouillon.current.querySelector('textarea');
    if (!champ) return;
    brouillonFocalise.current = brouillon;
    champ.focus();
  }, [brouillon, actif]);
  const saisieOuverte = Boolean(brouillon) || reponse !== null || edition !== null;
  const personnes = usePersonnes({ caseId, actif: Boolean(actif) && statut === 'ok' && (aDesMentions || saisieOuverte), fils });

  useEffect(() => {
    if (!filCible) {
      traite.current = null;
      setCibleActive(null);
      return;
    }
    if (!actif || statut !== 'ok' || visible === false || traite.current === filCible) return;
    const trouve = fils.find((f) => f.id === filCible);
    if (!trouve) {
      traite.current = filCible;
      setMessage({ erreur: true, texte: k('fil_introuvable') });
      return;
    }
    if (trouve.resolu === true && !resolus) {
      setResolus(true);
      setMessage({ erreur: false, texte: k('fil_resolu') });
      return;
    }
    const element = racine.current ? [...racine.current.querySelectorAll('[data-fil-id]')].find((e) => e.getAttribute('data-fil-id') === filCible) : null;
    if (!element) return;
    traite.current = filCible;
    setCibleActive(filCible);
    if (typeof element.scrollIntoView === 'function') {
      const reduit = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      element.scrollIntoView({ block: 'center', behavior: reduit ? 'auto' : 'smooth' });
    }
  }, [filCible, actif, statut, visible, fils, resolus]);

  const executer = async (appel) => {
    setMessage(null);
    const r = await appel();
    if (!r.ok) setMessage({ erreur: true, texte: k(`err_${r.code}`) });
    return r.ok;
  };

  const voir = (fil) => {
    setMessage(onVoir(fil) ? null : { erreur: true, texte: k('introuvable_texte') });
  };

  if (!actif) return <p className="fl-revue-etat">{k('indisponible')}</p>;

  const ouverts = fils.filter((f) => f.resolu !== true);
  const visibles = resolus ? fils : ouverts;

  let corps;
  if (statut === 'erreur') {
    corps = (
      <p className="fl-revue-erreur" role="alert">
        {k('erreur')}
        {' '}
        <button type="button" className="fl-redac-action" onClick={onRecharger}>{t('casedetail.redaction.revue.reessayer')}</button>
      </p>
    );
  } else if (statut !== 'ok') {
    corps = <p className="fl-revue-etat" role="status">{k('chargement')}</p>;
  } else if (visibles.length === 0) {
    corps = <p className="fl-revue-etat">{resolus ? k('vide_resolus') : k('vide')}</p>;
  } else {
    corps = (
      <ul className="fl-revue-fils">
        {visibles.map((fil) => (
          <li key={fil.id} className={fil.resolu ? 'fl-revue-fil fl-revue-fil-resolu' : 'fl-revue-fil'} data-fil-id={fil.id} data-cible={cibleActive === fil.id ? 'true' : undefined}>
            {fil.orphelin ? (
              <span className="fl-revue-fil-extrait fl-revue-fil-orphelin">{k('orphelin', { extrait: fil.extrait })}</span>
            ) : (
              <button type="button" className="fl-revue-fil-extrait" onClick={() => voir(fil)}>{k('extrait', { extrait: fil.extrait })}</button>
            )}
            <Message
              message={fil}
              k={k}
              utilisateurId={utilisateurId}
              enEdition={edition === fil.id}
              onEdition={setEdition}
              onModifier={(id, c) => executer(() => onModifier(id, c))}
              onSupprimer={setSuppression}
              caseId={caseId}
              personnes={personnes}
            />
            {fil.reponses.map((r) => (
              <div key={r.id} className="fl-revue-reponse">
                <Message
                  message={r}
                  k={k}
                  utilisateurId={utilisateurId}
                  enEdition={edition === r.id}
                  onEdition={setEdition}
                  onModifier={(id, c) => executer(() => onModifier(id, c))}
                  onSupprimer={setSuppression}
                  caseId={caseId}
                  personnes={personnes}
                />
              </div>
            ))}
            {suppression && (fil.id === suppression || fil.reponses.some((r) => r.id === suppression)) && (
              <div className="fl-revue-confirmation" role="group" aria-label={k('confirmer_suppression')}>
                <span>{k('confirmer_suppression')}</span>
                <button type="button" className="fl-redac-action" onClick={async () => { const id = suppression; setSuppression(null); await executer(() => onSupprimer(id)); }}>{k('confirmer')}</button>
                <button type="button" className="fl-redac-action" onClick={() => setSuppression(null)}>{k('annuler')}</button>
              </div>
            )}
            {reponse === fil.id ? (
              <Saisie libelle={k('champ_reponse')} onEnvoyer={(c) => executer(() => onRepondre(fil.id, c))} onAnnuler={() => setReponse(null)} k={k} nomBouton={k('publier')} caseId={caseId} personnes={personnes} />
            ) : (
              <span className="fl-revue-actions">
                <button type="button" className="fl-redac-action" onClick={() => setReponse(fil.id)}>{k('repondre')}</button>
                <button type="button" className="fl-redac-action" onClick={() => executer(() => onResoudre(fil.id, fil.resolu !== true))}>
                  {fil.resolu ? k('rouvrir') : k('resoudre')}
                </button>
              </span>
            )}
          </li>
        ))}
      </ul>
    );
  }

  return (
    <section className="fl-revue" aria-label={k('titre')} ref={racine}>
      <div className="fl-revue-entete">
        <h3 className="fl-revue-titre">{statut === 'ok' ? k('titre_nombre', { count: ouverts.length }) : k('titre')}</h3>
        {statut === 'ok' && (
          <button type="button" className="fl-redac-action" onClick={() => setResolus((v) => !v)}>
            {resolus ? k('masquer_resolus') : k('afficher_resolus')}
          </button>
        )}
      </div>
      {brouillon && (
        <div className="fl-revue-nouveau" ref={zoneBrouillon}>
          <span className="fl-revue-meta">{k('nouveau')}</span>
          <span className="fl-revue-extrait">{k('extrait', { extrait: brouillon.extrait })}</span>
          <Saisie libelle={k('champ')} onEnvoyer={(c) => executer(() => onPublier(c))} onAnnuler={onAnnulerBrouillon} k={k} nomBouton={k('publier')} caseId={caseId} personnes={personnes} />
        </div>
      )}
      {message && <p className={message.erreur ? 'fl-revue-erreur' : 'fl-revue-info'} role={message.erreur ? 'alert' : 'status'}>{message.texte}</p>}
      {corps}
      <p className="fl-revue-note">{k('note')}</p>
    </section>
  );
}
