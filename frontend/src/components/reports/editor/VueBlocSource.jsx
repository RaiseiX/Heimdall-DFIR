import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { NodeViewWrapper, ReactNodeViewRenderer } from '@tiptap/react';
import { reportsAPI } from '../../../utils/api';
import { enregistrerPurge } from '../../../utils/sessionExit';
import { blocValide, champsModifies, copieBloc, dateUtcBloc } from '../collab/blocSource';
import { verifierFraicheur } from './fraicheurBlocs';
import './blocs.css';

const gardees = new Set();

export const oublierGardees = () => gardees.clear();
enregistrerPurge(oublierGardees);

const cleBloc = (caseId, b) => `${caseId}|${b.type}|${JSON.stringify(b.ref)}|${b.empreinte}`;

function codeErreur(e) {
  const r = e && e.response ? e.response : null;
  const code = r && r.data && typeof r.data.code === 'string' ? r.data.code : '';
  if (code === 'bloc_hors_dossier' || code === 'bloc_fige_invalide') return code;
  if (r && r.status === 429) return 'limite';
  if (r && r.status === 404) return 'bloc_hors_dossier';
  return 'remplacer';
}

function liste(valeurs, langue) {
  try {
    return new Intl.ListFormat(langue, { style: 'long', type: 'conjunction' }).format(valeurs);
  } catch {
    return valeurs.join(', ');
  }
}

function Corps({ attrs, k }) {
  const f = attrs.fige;
  if (attrs.type === 'ioc') {
    const statut = f.malveillant === true ? k('malveillant') : f.malveillant === false ? k('non_malveillant') : k('non_renseigne');
    return (
      <div className="fl-bloc-ligne">
        <span className="fl-bloc-k">{k('type_ioc')}</span>
        <span className="fl-bloc-v fl-bloc-mono">{f.valeur}</span>
        <span className="fl-bloc-k">{`${f.type} · ${statut}`}</span>
      </div>
    );
  }
  if (attrs.type === 'preuve') {
    return (
      <>
        <div className="fl-bloc-ligne">
          <span className="fl-bloc-k">{k('type_preuve')}</span>
          <span className="fl-bloc-v fl-bloc-nom">{f.nom}</span>
          {f.piece !== null && <span className="fl-bloc-k">{k('piece', { n: f.piece })}</span>}
        </div>
        <div className="fl-bloc-ligne fl-bloc-ligne-serree">
          <span className="fl-bloc-k">{k('sha256')}</span>
          <span className="fl-bloc-v fl-bloc-mono fl-bloc-sha">{f.sha256}</span>
        </div>
      </>
    );
  }
  if (attrs.type === 'evenement') {
    const detail = [f.hote, f.utilisateur, f.source].filter((v) => typeof v === 'string' && v !== '').join(' · ');
    return (
      <>
        <div className="fl-bloc-ligne">
          <span className="fl-bloc-k">{k('type_evenement')}</span>
          <span className="fl-bloc-v fl-bloc-mono">{f.horodatage ? dateUtcBloc(f.horodatage, true) : k('sans_horodatage')}</span>
          <span className="fl-bloc-description">{f.description}</span>
          {detail && <span className="fl-bloc-k">{detail}</span>}
        </div>
        {f.chemin && <div className="fl-bloc-ligne fl-bloc-ligne-serree"><span className="fl-bloc-v fl-bloc-mono fl-bloc-chemin">{f.chemin}</span></div>}
      </>
    );
  }
  if (attrs.type === 'technique') {
    return (
      <div className="fl-bloc-ligne">
        <span className="fl-bloc-k">{k('type_technique')}</span>
        <span className="fl-bloc-v fl-bloc-mono">{f.techniqueId}</span>
        <span className="fl-bloc-description">{f.nom}</span>
        <span className="fl-bloc-k">{`${f.tactique} · ${k('technique_confirmee')}`}</span>
      </div>
    );
  }
  return (
    <>
      <div className="fl-bloc-k fl-bloc-entete">{k('carnet_titre', { titre: f.titre })}</div>
      <div className="fl-bloc-texte">{f.texte}</div>
    </>
  );
}

export default function VueBlocSource({ node, editor, extension, updateAttributes }) {
  const { t, i18n } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.blocs.${cle}`, o);
  const attrs = node.attrs;
  const caseId = extension && extension.options ? extension.options.caseId : null;
  const valide = blocValide(attrs);
  const [fraicheur, setFraicheur] = useState({ statut: 'chargement' });
  const [courant, setCourant] = useState(null);
  const [essai, setEssai] = useState(0);
  const [occupe, setOccupe] = useState(false);
  const [erreur, setErreur] = useState(null);
  const [detailEnCours, setDetailEnCours] = useState(false);
  const vivant = useRef(true);
  const [, forcer] = useState(0);
  const cle = valide && caseId ? cleBloc(caseId, attrs) : null;
  const gardee = cle !== null && gardees.has(cle);

  useEffect(() => {
    vivant.current = true;
    return () => { vivant.current = false; };
  }, []);

  const modifiable = useCallback(() => {
    const regle = extension && extension.options ? extension.options.modifiable : null;
    return Boolean(editor && editor.isEditable) && (typeof regle === 'function' ? regle() !== false : true);
  }, [editor, extension]);
  const peut = modifiable();

  useEffect(() => {
    if (!editor) return undefined;
    let dernier = modifiable();
    const surTransaction = () => {
      const suivant = modifiable();
      if (suivant !== dernier) {
        dernier = suivant;
        forcer((n) => n + 1);
      }
    };
    editor.on('transaction', surTransaction);
    return () => { editor.off('transaction', surTransaction); };
  }, [editor, modifiable]);

  useEffect(() => {
    if (!valide || !caseId || attrs.type === 'carnet') {
      setFraicheur({ statut: attrs.type === 'carnet' ? 'a_jour' : 'inconnue' });
      return undefined;
    }
    let vivant = true;
    setFraicheur({ statut: 'chargement' });
    setCourant(null);
    verifierFraicheur(caseId, attrs, { forcer: essai > 0 }).then(
      (statut) => { if (vivant) setFraicheur({ statut }); },
      () => { if (vivant) setFraicheur({ statut: 'erreur' }); },
    );
    return () => { vivant = false; };
  }, [cle, essai]);

  const statut = fraicheur.statut;

  const voirChangements = async () => {
    if (detailEnCours || courant || !caseId || !valide) return;
    setDetailEnCours(true);
    try {
      const { data } = await reportsAPI.figerBloc(caseId, { type: attrs.type, ref: attrs.ref });
      if (vivant.current && blocValide(data) && data.type === attrs.type) setCourant(data);
    } catch (e) {
      if (vivant.current && e && e.response && e.response.status === 429) setFraicheur({ statut: 'erreur' });
    } finally {
      if (vivant.current) setDetailEnCours(false);
    }
  };

  const remplacer = async () => {
    if (occupe || !modifiable()) return;
    setOccupe(true);
    setErreur(null);
    try {
      const { data } = await reportsAPI.figerBloc(caseId, { type: attrs.type, ref: attrs.ref });
      if (!blocValide(data) || data.type !== attrs.type) throw new Error('bloc');
      updateAttributes(copieBloc(data));
      setEssai((n) => n + 1);
    } catch (e) {
      setErreur(codeErreur(e));
    } finally {
      setOccupe(false);
    }
  };

  const garder = () => {
    if (cle === null) return;
    gardees.add(cle);
    forcer((n) => n + 1);
  };

  const date = dateUtcBloc(attrs.figeLe);
  const figee = k('fige_le', { date });

  let pied;
  let alerte = false;
  if (attrs.type === 'carnet') {
    const f = attrs.fige || {};
    const copie = [k('carnet_copie', { date: dateUtcBloc(f.date || attrs.figeLe) }), f.auteur ? k('carnet_par', { auteur: f.auteur }) : null].filter(Boolean).join(' ');
    pied = <span>{`${copie} · ${k('carnet_figee')}`}</span>;
  } else {
    const debut = attrs.type === 'preuve' && attrs.fige ? `${k('versee_le', { date: dateUtcBloc(attrs.fige.verseeLe, true) })} · ${figee}` : figee;
    if (statut === 'chargement') pied = <span>{`${debut} · ${k('verification')}`}</span>;
    else if (statut === 'a_jour') pied = <span>{`${debut} · ${k('a_jour')}`}</span>;
    else if (statut === 'inconnue') pied = <span>{debut}</span>;
    else if (statut === 'erreur') {
      pied = (
        <span>
          {`${debut} · ${k('non_verifiee')}`}
          {peut && (
            <>
              {' · '}
              <button type="button" className="fl-redac-action" onClick={() => setEssai((n) => n + 1)}>{k('reverifier')}</button>
            </>
          )}
        </span>
      );
    } else if (gardee) {
      pied = <span>{`${debut} · ${statut === 'supprimee' ? k('gardee_supprimee') : k('gardee')}`}</span>;
    } else if (statut === 'modifiee') {
      alerte = true;
      const champs = courant ? champsModifies(attrs.fige, courant.fige).map((c) => k(`champ_${c}`)).sort((a, b) => a.localeCompare(b, i18n.language)) : [];
      const detail = champs.length ? ` : ${k('modifiee_champs', { count: champs.length, liste: liste(champs, i18n.language) })}` : '';
      pied = (
        <span>
          {`${k('modifiee', { date })}${detail}`}
          {peut && (
            <>
              {!courant && (
                <>
                  {' · '}
                  <button type="button" className="fl-redac-action" disabled={detailEnCours} onClick={voirChangements}>{k('voir_changements')}</button>
                </>
              )}
              {' · '}
              <button type="button" className="fl-redac-action" disabled={occupe} onClick={remplacer}>{occupe ? k('remplacement') : k('remplacer')}</button>
              {' · '}
              <button type="button" className="fl-redac-action" disabled={occupe} onClick={garder}>{k('garder')}</button>
            </>
          )}
        </span>
      );
    } else {
      pied = (
        <span>
          <strong className="fl-bloc-supprimee">{k('supprimee', { date })}</strong>
          {peut && (
            <>
              {' · '}
              <button type="button" className="fl-redac-action" onClick={garder}>{k('garder')}</button>
            </>
          )}
        </span>
      );
    }
  }

  return (
    <NodeViewWrapper className="fl-bloc-corps" data-type={attrs.type} data-statut={statut}>
      <div className="fl-bloc" contentEditable={false} role="group" aria-label={k('groupe', { type: k(`type_${attrs.type}`) })}>
        {valide ? <Corps attrs={attrs} k={k} /> : null}
        <div className={alerte ? 'fl-bloc-pied fl-bloc-alerte' : 'fl-bloc-pied'} role="status">{pied}</div>
        {erreur && <p className="fl-bloc-erreur" role="alert">{k(erreur === 'remplacer' ? 'err_remplacer' : `err_${erreur}`)}</p>}
      </div>
    </NodeViewWrapper>
  );
}

export const rendreVueBloc = () => ReactNodeViewRenderer(VueBlocSource, { className: 'fl-bloc-vue' });
