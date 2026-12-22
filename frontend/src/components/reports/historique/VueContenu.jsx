import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { useChargement } from './useChargement';
import EtatChargement, { erreurVue } from './EtatChargement';
import RenduBlocs from './RenduBlocs';

function charger(caseId, selection) {
  if (selection.id === 'rejeu') return reportsAPI.historiqueRejeu(caseId, selection.rejeuSeq).then((r) => r.data.contenu);
  if (selection.id === 'courant') return null;
  return reportsAPI.version(caseId, selection.id).then((r) => r.data.version.contenu);
}

function groupByRestriction(units) {
  const nodes = [];
  let group = null;
  units.forEach((u) => {
    const paragraph = { n: 'paragraph', c: [{ t: String(u.texte ?? u.apres ?? ''), m: {} }] };
    const attrs = u.restriction && u.restriction.after;
    const key = attrs ? JSON.stringify(attrs) : '';
    if (!key) {
      group = null;
      nodes.push(paragraph);
    } else if (group && group.key === key) group.node.c.push(paragraph);
    else {
      group = { key, node: { n: 'restrictedPassage', a: attrs, c: [paragraph] } };
      nodes.push(group.node);
    }
  });
  return nodes;
}

function contenuDepuisUnites(sections) {
  return {
    sections: (Array.isArray(sections) ? sections : []).map((s) => [
      s.cle,
      groupByRestriction(Array.isArray(s.unites) ? s.unites : []),
    ]),
  };
}

export default function VueContenu({ caseId, selection }) {
  const { t } = useTranslation();
  const h = (cle) => t(`casedetail.redaction.historique.${cle}`);
  const courant = selection.id === 'courant';
  const etat = useChargement(
    () => (courant
      ? reportsAPI.comparerVersions(caseId, 'courant', 'courant').then((r) => contenuDepuisUnites(r.data.sections))
      : charger(caseId, selection)),
    [caseId, selection.id, selection.rejeuSeq],
  );
  if (etat.statut !== 'ok') {
    return <EtatChargement etat={etat} erreur={erreurVue(h, etat)} />;
  }
  return <RenduBlocs contenu={etat.donnees} />;
}
