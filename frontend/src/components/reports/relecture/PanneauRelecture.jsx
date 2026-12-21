import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { libelleSection } from '../editor/sections';
import { LANGUES_RELECTURE } from './useRelecture';
import './relecture.css';

const parametresMessage = (params, libelleSec) => (params && params.section ? { ...params, section: libelleSec(params.section) } : params);

function Remarque({ remarque, choisie, ignoree, onVoir, onBascule, onRemplacer, t, k, kr, libelleSec }) {
  return (
    <li className="fl-relecture-item" data-choisie={choisie ? 'true' : undefined} data-relecture-item={remarque.regle} data-empreinte={remarque.empreinte}>
      <button type="button" className="fl-relecture-voir" aria-current={choisie ? 'true' : undefined} onClick={() => onVoir(remarque)}>
        <span className="fl-relecture-meta">
          <span className="fl-relecture-regle">{kr(`regle_${remarque.regle}`)}</span>
          <span className="fl-relecture-section">{libelleSec(remarque.section)}</span>
        </span>
        <span className="fl-relecture-extrait">{k('relecture.extrait', { extrait: remarque.extrait })}</span>
        <span className="fl-relecture-message">{t(remarque.message.cle, parametresMessage(remarque.message.params, libelleSec))}</span>
      </button>
      {!ignoree && onRemplacer && remarque.suggestion && (
        <span className="fl-relecture-suggestion" data-relecture-suggestion>
          <span>{kr('valeur_proche')}</span>
          <span className="fl-relecture-valeur">{remarque.suggestion}</span>
          <span aria-hidden="true">·</span>
          <button type="button" className="fl-redac-action" onClick={() => onRemplacer(remarque)}>{kr('remplacer')}</button>
        </span>
      )}
      <button type="button" className="fl-redac-action fl-relecture-ignorer" onClick={() => onBascule(remarque.empreinte)}>
        {ignoree ? k('relecture.reactiver') : k('relecture.ignorer')}
      </button>
    </li>
  );
}

export default function PanneauRelecture({
  actif, raison, langue, actives, ignoreesPresentes, choisie, onLangue, onVoir, onIgnorer, onReactiver, onRemplacer,
}) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const kr = (cle, o) => t(`casedetail.redaction.relecture.${cle}`, o);
  const [montrerIgnorees, setMontrerIgnorees] = useState(false);
  const libelleSec = (cle) => libelleSection(k, cle);
  const nbIgnorees = ignoreesPresentes.length;
  return (
    <div className="fl-relecture" data-relecture-panneau>
      <div className="fl-relecture-langue" role="group" aria-label={kr('regles_langue')}>
        <span className="fl-relecture-langue-titre">{kr('regles_langue')}</span>
        {LANGUES_RELECTURE.map((code) => (
          <button
            key={code}
            type="button"
            className="fl-redac-segment"
            aria-pressed={langue === code ? 'true' : 'false'}
            disabled={!actif}
            onClick={() => onLangue(code)}
          >
            {kr(`langue_${code}`)}
          </button>
        ))}
      </div>
      <p className="fl-relecture-note">{kr('note')}</p>
      {!actif && <p className="fl-relecture-indisponible" role="status">{kr(`indisponible_${raison || 'connexion'}`)}</p>}
      {actif && actives.length === 0 && <p className="fl-relecture-vide" role="status">{kr('aucune')}</p>}
      {actif && actives.length > 0 && (
        <ul className="fl-relecture-liste">
          {actives.map((r) => (
            <Remarque
              key={r.empreinte}
              remarque={r}
              choisie={choisie === r.empreinte}
              onVoir={onVoir}
              onBascule={onIgnorer}
              onRemplacer={onRemplacer}
              t={t}
              k={k}
              kr={kr}
              libelleSec={libelleSec}
            />
          ))}
        </ul>
      )}
      {actif && nbIgnorees > 0 && (
        <div className="fl-relecture-pied">
          <span>{kr('ignorees', { count: nbIgnorees })}</span>
          <span aria-hidden="true">·</span>
          <button type="button" className="fl-redac-action" aria-expanded={montrerIgnorees ? 'true' : 'false'} onClick={() => setMontrerIgnorees((v) => !v)}>
            {montrerIgnorees ? kr('masquer') : kr('afficher')}
          </button>
        </div>
      )}
      {actif && nbIgnorees > 0 && montrerIgnorees && (
        <ul className="fl-relecture-liste fl-relecture-liste-ignorees">
          {ignoreesPresentes.map((r) => (
            <Remarque
              key={r.empreinte}
              remarque={r}
              choisie={false}
              ignoree
              onVoir={onVoir}
              onBascule={onReactiver}
              t={t}
              k={k}
              kr={kr}
              libelleSec={libelleSec}
            />
          ))}
        </ul>
      )}
    </div>
  );
}
