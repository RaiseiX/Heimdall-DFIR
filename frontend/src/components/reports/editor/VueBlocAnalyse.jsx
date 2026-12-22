import { Component, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { NodeViewWrapper, ReactNodeViewRenderer } from '@tiptap/react';
import { dateUtcBloc } from '../collab/blocSource';
import { blocAnalyseValide, copieBlocAnalyse } from '../collab/blocAnalyse';
import { lireContenu, releverAnalyse } from './contenuAnalyse';
import ErreurAnalyse from './ErreurAnalyse';
import useModifiable from './useModifiable';
import DialogueMatrice from './DialogueMatrice';
import { Chronologie, contenuLisible, Graphiques, MatriceAttack, MatriceRisque, regrouperAttack } from './RendusAnalyse';
import './blocs.css';
import './analyses.css';

export class BorneRendu extends Component {
  constructor(props) {
    super(props);
    this.state = { echec: false };
  }

  static getDerivedStateFromError() {
    return { echec: true };
  }

  render() {
    if (this.state.echec) return <ErreurAnalyse erreur={{ code: 'illisible' }} k={this.props.k} onReessayer={this.props.onReessayer} />;
    return this.props.children;
  }
}

const RENDUS = { matrice_risque: MatriceRisque, attack: MatriceAttack, chronologie: Chronologie, graphique: Graphiques };

export default function VueBlocAnalyse({ node, editor, extension, updateAttributes }) {
  const { t, i18n } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.analyses.${cle}`, o);
  const attrs = node.attrs;
  const caseId = extension && extension.options ? extension.options.caseId : null;
  const valide = blocAnalyseValide(attrs);
  const { peut } = useModifiable(editor, extension);
  const [lecture, setLecture] = useState({ statut: 'chargement' });
  const [essai, setEssai] = useState(0);
  const [occupe, setOccupe] = useState(false);
  const [erreurReleve, setErreurReleve] = useState(null);
  const [edition, setEdition] = useState(false);
  const vivant = useRef(true);

  useEffect(() => {
    vivant.current = true;
    return () => { vivant.current = false; };
  }, []);

  useEffect(() => {
    if (!valide || !caseId) {
      setLecture({ statut: 'erreur', erreur: { code: 'illisible' } });
      return undefined;
    }
    let actif = true;
    setLecture({ statut: 'chargement' });
    lireContenu(caseId, attrs.instantane).then(
      (data) => {
        if (!actif) return;
        if (data.type !== attrs.type || data.empreinte !== attrs.empreinte) setLecture({ statut: 'erreur', erreur: { code: 'incoherent' } });
        else if (!contenuLisible(attrs.type, data.contenu)) setLecture({ statut: 'erreur', erreur: { code: 'illisible' } });
        else setLecture({ statut: 'ok', contenu: data.contenu });
      },
      (erreur) => { if (actif) setLecture({ statut: 'erreur', erreur }); },
    );
    return () => { actif = false; };
  }, [caseId, valide, attrs.type, attrs.instantane, attrs.empreinte, essai]);

  const relever = async () => {
    if (occupe || !peut || !valide) return;
    setOccupe(true);
    setErreurReleve(null);
    try {
      const nouveaux = await releverAnalyse(caseId, attrs.type);
      if (vivant.current) updateAttributes(copieBlocAnalyse(nouveaux));
    } catch (erreur) {
      if (vivant.current) setErreurReleve(erreur);
    } finally {
      if (vivant.current) setOccupe(false);
    }
  };

  const remplacerParMatrice = (nouveaux) => {
    setEdition(false);
    updateAttributes(copieBlocAnalyse(nouveaux));
  };

  const libelleType = k(`type_${attrs.type}`);
  const Rendu = RENDUS[attrs.type];
  const date = dateUtcBloc(attrs.releveLe);
  const releveLe = k('releve_le', { date });

  let corps = null;
  if (lecture.statut === 'chargement') corps = <p className="fl-an-statut" role="status">{k('chargement')}</p>;
  else if (lecture.statut === 'erreur') corps = <ErreurAnalyse erreur={lecture.erreur} k={k} onReessayer={() => setEssai((n) => n + 1)} />;
  else if (Rendu) {
    corps = (
      <BorneRendu key={essai} k={k} onReessayer={() => setEssai((n) => n + 1)}>
        <Rendu contenu={lecture.contenu} k={k} releveLe={attrs.releveLe} langue={i18n.language} />
      </BorneRendu>
    );
  }

  let pied = releveLe;
  if (lecture.statut === 'ok' && attrs.type === 'chronologie') {
    const c = lecture.contenu;
    const nombre = c.total === c.affichees ? k('evenements', { count: c.affichees }) : k('evenements_sur', { count: c.affichees, total: c.total });
    pied = `${nombre} · ${releveLe} · ${k('chronologie_fuseau')}`;
  } else if (lecture.statut === 'ok' && attrs.type === 'attack') {
    pied = `${releveLe} · ${k('attack_tactiques', { count: regrouperAttack(lecture.contenu).ordre.length })}`;
  }

  return (
    <NodeViewWrapper className="fl-bloc-corps" data-type={attrs.type} data-statut={lecture.statut}>
      <div className="fl-bloc fl-analyse" contentEditable={false} role="group" aria-label={k('groupe', { type: libelleType })}>
        <div className="fl-bloc-k fl-bloc-entete">{libelleType}</div>
        {corps}
        <div className="fl-bloc-pied" role="status">
          <span>{pied}</span>
          {peut && valide && attrs.type !== 'matrice_risque' && (
            <>
              {' · '}
              <button type="button" className="fl-redac-action" disabled={occupe} onClick={relever}>{occupe ? k('releve_en_cours') : k('relever_encore')}</button>
            </>
          )}
          {peut && valide && attrs.type === 'matrice_risque' && lecture.statut === 'ok' && (
            <>
              {' · '}
              <button type="button" className="fl-redac-action" onClick={() => setEdition(true)}>{k('modifier_constats')}</button>
            </>
          )}
        </div>
        {erreurReleve && <ErreurAnalyse erreur={erreurReleve} k={k} onReessayer={relever} occupe={occupe} />}
        {edition && lecture.statut === 'ok' && createPortal(
          <DialogueMatrice
            caseId={caseId}
            initial={lecture.contenu.constats}
            onValider={remplacerParMatrice}
            onFermer={() => setEdition(false)}
          />,
          document.body,
        )}
      </div>
    </NodeViewWrapper>
  );
}

export const rendreVueAnalyse = () => ReactNodeViewRenderer(VueBlocAnalyse, { className: 'fl-bloc-vue' });
