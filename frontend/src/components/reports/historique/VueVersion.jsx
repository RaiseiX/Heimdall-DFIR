import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import VueComparaison from './VueComparaison';
import VueContenu from './VueContenu';
import VueAttribution from './VueAttribution';

const VUES = ['comparer', 'contenu', 'attribution'];

export default function VueVersion({ caseId, selection, versions = [] }) {
  const { t } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const rejeu = selection.id === 'rejeu';
  const courant = selection.id === 'courant';
  const vues = rejeu ? ['contenu'] : VUES;
  const [vue, setVue] = useState(vues.includes(selection.vueInitiale) ? selection.vueInitiale : vues[vues.length - 1]);
  let titre;
  if (rejeu) titre = h('etat_a_seq', { seq: selection.rejeuSeq });
  else if (courant) titre = h('version_courante');
  else if (selection.libelle) titre = h('version_titre', { numero: selection.numero, libelle: selection.libelle });
  else titre = h('version_titre_sans_nom', { numero: selection.numero });
  return (
    <div className="fl-hist-vue">
      <div className="fl-hist-vue-tete">
        <div className="fl-hist-vue-titre">
          <span className="fl-hist-qui">{titre}</span>
          {vue === 'comparer' && !courant && (
            <>
              <span className="fl-hist-secondaire">{h('comparee_a')}</span>
              <span className="fl-hist-qui">{h('la_version_courante')}</span>
            </>
          )}
        </div>
        {!rejeu && (
          <div className="fl-hist-vues" role="tablist" aria-label={h('vue')}>
            {vues.map((v) => (
              <button
                key={v}
                type="button"
                role="tab"
                className="fl-hist-onglet"
                aria-selected={vue === v ? 'true' : 'false'}
                onClick={() => setVue(v)}
              >
                {h(`vue_${v}`)}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="fl-hist-vue-corps">
        {vue === 'comparer' && <VueComparaison caseId={caseId} de={selection.id} />}
        {vue === 'contenu' && <VueContenu caseId={caseId} selection={selection} />}
        {vue === 'attribution' && <VueAttribution caseId={caseId} versionId={selection.id} versions={versions} />}
      </div>
    </div>
  );
}
