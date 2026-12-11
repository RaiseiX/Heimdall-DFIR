import { useTranslation } from 'react-i18next';
import { SECTIONS_EDITEUR, libelleSection } from './sections';

export default function PlanRapport({ etats, courante, presences, onAller, onProchaineVide, onProchainIa }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const kl = (cle) => t(`casedetail.redaction.${cle}`);

  const lignes = SECTIONS_EDITEUR.map((cle) => ({ cle, ...(etats[cle] || { mots: 0, ia: 0 }) }));
  const redigees = lignes.filter((l) => l.mots > 0).length;
  const passagesIa = lignes.reduce((n, l) => n + l.ia, 0);
  const bilan = [k('plan_redigees', { count: redigees, total: lignes.length })];
  if (passagesIa > 0) bilan.push(k('plan_ia', { count: passagesIa }));

  return (
    <nav className="fl-redac-plan" aria-label={k('plan_titre')}>
      <p className="fl-redac-plan-bilan" data-plan-bilan="1">{bilan.join(' · ')}</p>
      <ol className="fl-redac-plan-liste">
        {lignes.map((l) => {
          const presents = presences[l.cle] || [];
          return (
            <li key={l.cle}>
              <button
                type="button"
                className="fl-redac-plan-item"
                data-plan={l.cle}
                aria-current={courante === l.cle ? 'location' : undefined}
                onClick={() => onAller(l.cle)}
              >
                <span className="fl-redac-plan-nom">{libelleSection(kl, l.cle)}</span>
                <span className="fl-redac-plan-etat">
                  {l.mots ? k('mots', { count: l.mots }) : k('vide')}
                  {l.ia > 0 && <span className="fl-redac-etat-ia">{` · ${k('ia_a_verifier', { n: l.ia })}`}</span>}
                </span>
                {presents.length > 0 && (
                  <span className="fl-redac-plan-presents">
                    {presents.map((m) => (
                      <span key={m.id} className={`fl-redac-presence-initiale fl-teinte-${m.teinte}`} data-plan-presence={m.id} aria-hidden="true">{[...m.nom][0].toUpperCase()}</span>
                    ))}
                    <span className="sr-only">{k('plan_presents', { noms: presents.map((m) => m.nom).join(', ') })}</span>
                  </span>
                )}
              </button>
            </li>
          );
        })}
      </ol>
      <div className="fl-redac-plan-actions">
        <button type="button" className="fl-redac-action" disabled={!lignes.some((l) => l.mots === 0)} onClick={onProchaineVide}>{k('plan_prochaine_vide')}</button>
        <button type="button" className="fl-redac-action" disabled={passagesIa === 0} onClick={onProchainIa}>{k('plan_prochain_ia')}</button>
      </div>
    </nav>
  );
}
