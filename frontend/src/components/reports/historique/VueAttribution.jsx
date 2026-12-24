import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import { useSectionLabel } from '../sections/sectionTitles';
import { useChargement } from './useChargement';
import EtatChargement, { erreurVue } from './EtatChargement';

const TEINTES = 8;

function identifier(h, segment, indices, versions) {
  if (segment.origine === 'anterieur') return { cle: 'anterieur', classe: 'anterieur', libelle: h('legende_anterieur') };
  if (segment.origine === 'ia') {
    const nom = segment.auteur && segment.auteur.nom;
    const modele = segment.modele;
    let libelle = h('legende_ia_sans_modele');
    if (modele && nom) libelle = h('legende_ia_valide', { modele, nom });
    else if (modele) libelle = h('legende_ia', { modele });
    return { cle: `ia:${modele || ''}:${nom || ''}`, classe: 'ia', libelle };
  }
  if (segment.origine === 'restauration') {
    const source = versions.find((v) => v.id === segment.version_source);
    const suffixe = source ? h('legende_restaure_depuis', { numero: source.numero }) : h('legende_restaure');
    const nom = segment.auteur && segment.auteur.nom;
    return {
      cle: `restauration:${segment.version_source || ''}:${nom || ''}`,
      classe: 'inconnu',
      libelle: nom ? `${nom}, ${suffixe}` : suffixe,
    };
  }
  if (segment.auteur && segment.auteur.id) {
    if (!indices.has(segment.auteur.id)) indices.set(segment.auteur.id, indices.size);
    const indice = indices.get(segment.auteur.id) % TEINTES;
    return { cle: `a:${segment.auteur.id}`, classe: String(indice), libelle: segment.auteur.nom || h('legende_inconnu') };
  }
  return { cle: 'inconnu', classe: 'inconnu', libelle: h('legende_inconnu') };
}

function Segments({ segments }) {
  return segments.map((s, i) => (
    <span key={i} className={`fl-auteur fl-auteur-${s.id.classe}`} data-auteur={s.id.libelle}>
      <span className="sr-only">{s.id.libelle} : </span>
      {s.texte}
    </span>
  ));
}

export default function VueAttribution({ caseId, versionId, versions = [] }) {
  const { t } = useTranslation();
  const h = (cle, o) => t(`casedetail.redaction.historique.${cle}`, o);
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const sectionLabel = useSectionLabel();
  const etat = useChargement(() => reportsAPI.attribution(caseId, versionId).then((r) => r.data), [caseId, versionId]);
  const modele = useMemo(() => {
    if (etat.statut !== 'ok') return null;
    const indices = new Map();
    const legende = new Map();
    const sections = (Array.isArray(etat.donnees && etat.donnees.sections) ? etat.donnees.sections : []).map((s) => ({
      cle: s.cle,
      blocs: (Array.isArray(s.blocs) ? s.blocs : []).map((b) => ({
        segments: (Array.isArray(b.segments) ? b.segments : []).map((seg) => {
          const id = identifier(h, seg, indices, versions);
          if (!legende.has(id.cle)) legende.set(id.cle, id);
          return { texte: String(seg.texte ?? ''), id };
        }),
      })).filter((b) => b.segments.length > 0),
    })).filter((s) => s.blocs.length > 0);
    return { sections, legende: [...legende.values()] };
  }, [etat.statut, etat.donnees, versions, t]);
  if (!modele) return <EtatChargement etat={etat} erreur={erreurVue(h, etat)} />;
  const anterieur = modele.legende.some((l) => l.classe === 'anterieur');
  return (
    <div className="fl-hist-attribution">
      <ul className="fl-hist-legende" data-legende aria-label={h('legende_auteurs')}>
        {modele.legende.map((l) => (
          <li key={l.cle}><span className={`fl-hist-trait fl-auteur-${l.classe}`} aria-hidden="true" />{l.libelle}</li>
        ))}
      </ul>
      {modele.sections.map((s) => (
        <section key={s.cle} className="fl-hist-section">
          <h3>{sectionLabel(s.cle)}</h3>
          {s.blocs.map((b, i) => <p key={i} className="fl-hist-paragraphe"><Segments segments={b.segments} /></p>)}
        </section>
      ))}
      {etat.donnees && etat.donnees.tronque && <p className="fl-hist-pied" role="status">{h('tronque')}</p>}
      {anterieur && <p className="fl-hist-pied">{h('non_attribue')}</p>}
    </div>
  );
}
