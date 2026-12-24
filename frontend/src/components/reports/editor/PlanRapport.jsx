import { useTranslation } from 'react-i18next';
import { SECTIONS_EDITEUR } from './sections';
import { useSectionLabel } from '../sections/sectionTitles';
import { libelleEtat, sectionSansContenu } from './etatSection';

export default function PlanRapport({ plan = null, etats, courante, presences, onAller, onProchaineVide, onProchainIa, onAddSection = null }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const sectionLabel = useSectionLabel();

  const etatDe = (cle) => etats[cle] || { mots: 0, ia: 0 };
  const lignes = plan
    ? [
      ...plan.ordre.map((e) => (e.type === 'fixe'
        ? { cle: e.cle, nom: e.titre, fixe: true, obligatoire: e.obligatoire, mots: 0, ia: 0 }
        : { cle: e.cle, nom: e.titre || sectionLabel(e.cle), fixe: false, custom: e.custom, obligatoire: e.obligatoire, ...etatDe(e.cle) })),
      ...plan.autres.map((cle) => ({ cle, nom: sectionLabel(cle), fixe: false, obligatoire: false, ...etatDe(cle) })),
    ]
    : SECTIONS_EDITEUR.map((cle) => ({ cle, nom: sectionLabel(cle), fixe: false, obligatoire: false, ...etatDe(cle) }));
  const redigeables = lignes.filter((l) => !l.fixe);
  const redigees = redigeables.filter((l) => !sectionSansContenu(l)).length;
  const passagesIa = lignes.reduce((n, l) => n + l.ia, 0);
  const bilan = [k('plan_redigees', { count: redigees, total: redigeables.length })];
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
                <span className="fl-redac-plan-nom">{l.nom}</span>
                <span className="fl-redac-plan-etat">
                  {l.fixe ? k('plan_texte_fixe') : libelleEtat(k, l)}
                  {l.custom && <span>{` · ${t('casedetail.redaction.sections.created_here')}`}</span>}
                  {l.obligatoire && <span>{` · ${k('obligatoire')}`}</span>}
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
        {onAddSection && <button type="button" className="fl-redac-action" data-plan-add onClick={onAddSection}>{t('casedetail.redaction.sections.add')}</button>}
        <button type="button" className="fl-redac-action" disabled={!redigeables.some(sectionSansContenu)} onClick={onProchaineVide}>{k('plan_prochaine_vide')}</button>
        <button type="button" className="fl-redac-action" disabled={passagesIa === 0} onClick={onProchainIa}>{k('plan_prochain_ia')}</button>
      </div>
    </nav>
  );
}
