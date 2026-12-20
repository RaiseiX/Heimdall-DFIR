import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSocket } from '../../../hooks/useSocket';
import { modelesAPI } from './modelesAPI';
import useEditeurModele from './useEditeurModele';
import { EditeurContexte } from './contexte';
import ApercuPage from './ApercuPage';
import ApercuPdfModele from './ApercuPdfModele';
import OngletStructure from './OngletStructure';
import OngletStyle from './OngletStyle';
import OngletBandes from './OngletBandes';
import OngletGarde from './OngletGarde';
import OngletFiligrane from './OngletFiligrane';
import OngletNeutralisation from './OngletNeutralisation';
import RapportImport from './RapportImport';
import './editeurModele.css';

const ONGLETS = ['structure', 'style', 'bandes', 'garde', 'filigrane', 'neutralisation'];
const VARIANTES = ['garde', 'corps', 'annexes'];

function court(v, vide) {
  if (v === undefined || v === null || v === '') return vide;
  if (typeof v === 'object') return '…';
  const s = String(v);
  return s.length > 40 ? `${s.slice(0, 39)}…` : s;
}

function Raison({ modele, ecriture, k }) {
  if (modele.origine === 'integre') return <p className="fl-mod-bandeau">{k('lecture_seule_integre')}</p>;
  if (modele.archive_le) return <p className="fl-mod-bandeau">{k('lecture_seule_archive')}</p>;
  if (!ecriture) return <p className="fl-mod-bandeau">{k('lecture_seule_role')}</p>;
  return null;
}

function heure(at, langue) {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString(langue, { hour: '2-digit', minute: '2-digit' });
}

function telecharger(blob, nom) {
  const url = window.URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = nom;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => window.URL.revokeObjectURL(url), 1000);
  }
}

function AvecSocket(props) {
  const { socket } = useSocket();
  return <Editeur {...props} socket={socket} />;
}

export default function EditeurModele({ socket, ...props }) {
  if (socket !== undefined || !props.ecriture) return <Editeur {...props} socket={socket ?? null} />;
  return <AvecSocket {...props} />;
}

function Editeur({ id, ecriture, socket, onFermer, onDuplique, rapportImport, onRapportFerme }) {
  const { t, i18n } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.${c}`, o);
  const e = useEditeurModele(id, { ecriture, socket });
  const [onglet, setOnglet] = useState('style');
  const [variante, setVariante] = useState('corps');
  const [mode, setMode] = useState('page');
  const [journalOuvert, setJournalOuvert] = useState(false);
  const [exportEtat, setExport] = useState({ enCours: false, erreur: null });

  const contexte = useMemo(() => ({
    etat: e.etat,
    modifier: e.modifier,
    modifiable: e.modifiable,
    saisieActive: e.saisieActive,
    presence: e.presence,
    definirChamp: e.definirChamp,
    finSaisie: e.finSaisie,
    erreurs: e.erreur?.champs || {},
    templateId: id,
  }), [e.etat, e.modifier, e.modifiable, e.saisieActive, e.presence, e.definirChamp, e.finSaisie, e.erreur, id]);

  if (e.statut === 'chargement' && !e.modele) return <div className="fl-mod" role="status">{k('chargement')}</div>;
  if (e.statut === 'erreur' && !e.modele) {
    return (
      <div className="fl-mod" role="alert">
        <p>{k('erreur_chargement')}</p>
        <button type="button" className="fl-mod-action" onClick={e.recharger}>{k('reessayer')}</button>
      </div>
    );
  }

  const derniere = e.etat.journal[e.etat.journal.length - 1];
  const vide = k('etat.vide');
  const dupliquer = async () => { const copie = await e.dupliquer(); if (copie) onDuplique?.(copie); };
  const exporter = async () => {
    setExport({ enCours: true, erreur: null });
    try {
      const { data } = await modelesAPI.exporter(id);
      telecharger(new Blob([data], { type: 'application/zip' }), `${e.modele.name}.heimdall-template.zip`);
      setExport({ enCours: false, erreur: null, secondes: null });
    } catch (err) {
      const statut = err?.response?.status;
      const n = Number.parseInt(err?.response?.headers?.['retry-after'], 10);
      if (statut === 429) setExport({ enCours: false, erreur: Number.isFinite(n) && n > 0 ? 'limite_delai' : 'limite', secondes: Number.isFinite(n) && n > 0 ? n : null });
      else setExport({ enCours: false, erreur: statut === 403 ? 'interdit' : 'echec' });
    }
  };
  const Onglet = { structure: OngletStructure, style: OngletStyle, bandes: OngletBandes, garde: OngletGarde, filigrane: OngletFiligrane, neutralisation: OngletNeutralisation }[onglet];

  return (
    <EditeurContexte.Provider value={contexte}>
      <div className="fl-mod">
        <header className="fl-mod-tete">
          <div className="fl-mod-identite">
            <h2 className="fl-mod-nom">{e.modele.name}</h2>
            <span className="fl-mod-mono fl-mod-aide">
              {k('revision', { numero: e.etat.numero })} · {e.nombreModifications ? k('modifications', { count: e.nombreModifications }) : k('aucune_modification')}
            </span>
            {e.modifiable && !e.erreurCollab && (
              <span className="fl-mod-connexion" role="status" data-etat={e.connecte ? 'active' : 'coupee'}>
                {!e.enSession ? k('collab.connexion') : (e.connecte ? k('collab.connecte') : k('collab.deconnecte'))}
              </span>
            )}
          </div>
          <div className="fl-mod-commandes">
            {e.modifiable ? (
              <>
                <button type="button" className="fl-mod-action" disabled={!e.peutAnnuler || e.enCours} onClick={e.annuler}>{k('annuler')}</button>
                <button type="button" className="fl-mod-action fl-mod-action-forte" disabled={!e.nombreModifications || e.enCours || !e.saisieActive} onClick={e.enregistrer}>
                  {e.enCours ? k('enregistrement') : k('enregistrer', { numero: e.etat.numero + 1 })}
                </button>
              </>
            ) : (
              ecriture && <button type="button" className="fl-mod-action fl-mod-action-forte" onClick={dupliquer}>{k('dupliquer')}</button>
            )}
            {ecriture && e.modele.origine !== 'integre' && (
              <button type="button" className="fl-mod-action" disabled={exportEtat.enCours} onClick={exporter}>
                {exportEtat.enCours ? k('export.en_cours') : k('export.action')}
              </button>
            )}
            {onFermer && <button type="button" className="fl-mod-action" onClick={onFermer}>{k('fermer')}</button>}
          </div>
        </header>
        <Raison modele={e.modele} ecriture={ecriture} k={k} />
        {exportEtat.erreur && <p className="fl-mod-bandeau fl-mod-avertir" role="alert">{k(`export.erreur.${exportEtat.erreur}`, { secondes: exportEtat.secondes })}</p>}
        {rapportImport && <RapportImport rapport={rapportImport} onFermer={onRapportFerme} />}
        {e.erreurCollab && (
          <div className="fl-mod-bandeau fl-mod-avertir" role="alert">
            <span>{k(`collab.erreur.${e.erreurCollab}`)}</span>
            {e.erreurCollab !== 'lecture_seule' && <button type="button" className="fl-mod-action" onClick={e.recharger}>{k('collab.recharger')}</button>}
          </div>
        )}
        {e.erreur?.code === 'revision_depassee' && (
          <div className="fl-mod-bandeau fl-mod-avertir" role="alert">
            <span>{k('erreur_revision_depassee', { derniere: e.erreur.derniere })}</span>
            <button type="button" className="fl-mod-action" onClick={e.recharger}>{k('recharger')}</button>
          </div>
        )}
        {e.erreur?.code === 'modele_invalide' && (
          <p className="fl-mod-bandeau fl-mod-avertir" role="alert">{k('erreur_modele_invalide', { count: Object.keys(e.erreur.champs).length })}</p>
        )}
        {e.erreur?.code === 'synchronisation' && (
          <p className="fl-mod-bandeau fl-mod-avertir" role="alert">{k('erreur_synchronisation')}</p>
        )}
        {e.erreur && !['revision_depassee', 'modele_invalide', 'synchronisation'].includes(e.erreur.code) && e.statut === 'pret' && (
          <p className="fl-mod-bandeau fl-mod-avertir" role="alert">{k('erreur_serveur', { code: e.erreur.code })}</p>
        )}
        <div className="fl-mod-onglets" role="tablist">
          {ONGLETS.map((o) => (
            <button key={o} type="button" role="tab" id={`fl-mod-onglet-${o}`} aria-selected={onglet === o} aria-controls="fl-mod-panneau" className="fl-mod-onglet" onClick={() => setOnglet(o)}>
              {k(`onglets.${o}`)}
            </button>
          ))}
        </div>
        <div className="fl-mod-panneau" id="fl-mod-panneau" role="tabpanel" aria-labelledby={`fl-mod-onglet-${onglet}`}>
          <Onglet variante={variante} />
        </div>
        <div className="fl-mod-scene">
          {mode === 'pdf' && ecriture
            ? <ApercuPdfModele templateId={id} contenu={e.etat.courant} />
            : <ApercuPage contenu={e.etat.courant} variante={variante} templateId={id} />}
        </div>
        <footer className="fl-mod-etat">
          <span className="fl-mod-etat-gauche">
            {derniere && (
              <span>{k('etat.derniere', { libelle: derniere.libelle || derniere.chemin, avant: court(derniere.avant, vide), apres: court(derniere.apres, vide) })}</span>
            )}
            <button type="button" className="fl-mod-action" aria-expanded={journalOuvert} onClick={() => setJournalOuvert((v) => !v)}>
              {e.enSession ? k('etat.journal_commun', { count: e.journalCollab.length }) : k('etat.journal', { count: e.etat.journal.length })}
            </button>
          </span>
          {ecriture && (
            <span className="fl-mod-segment" role="group" aria-label={k('apercu_pdf.mode_libelle')}>
              {['page', 'pdf'].map((m) => (
                <button key={m} type="button" className="fl-mod-option" aria-pressed={mode === m} onClick={() => setMode(m)}>{k(`apercu_pdf.mode_${m}`)}</button>
              ))}
            </span>
          )}
          {(mode === 'page' || !ecriture) && (
            <span className="fl-mod-segment" role="group" aria-label={k('apercu.libelle', { variante: k(`variantes.${variante}`) })}>
              {VARIANTES.map((v) => (
                <button key={v} type="button" className="fl-mod-option" aria-pressed={variante === v} onClick={() => setVariante(v)}>{k(`variantes.${v}`)}</button>
              ))}
            </span>
          )}
          {journalOuvert && e.enSession && (
            <ol className="fl-mod-journal">
              {e.journalCollab.length === 0 && <li>{k('etat.journal_commun_vide')}</li>}
              {[...e.journalCollab].reverse().map((j, i) => (
                <li key={`${j.userId}-${j.cle}-${j.at}-${i}`}>
                  {k('etat.ligne_commune', { nom: j.nom, champ: j.cle, heure: heure(j.at, i18n.language) })}
                </li>
              ))}
            </ol>
          )}
          {journalOuvert && !e.enSession && (
            <ol className="fl-mod-journal">
              {e.etat.journal.length === 0 && <li>{k('etat.journal_vide')}</li>}
              {[...e.etat.journal].reverse().map((j, i) => (
                <li key={`${j.chemin}-${e.etat.journal.length - i}`}>
                  {k('etat.derniere', { libelle: j.libelle || j.chemin, avant: court(j.avant, vide), apres: court(j.apres, vide) })}
                </li>
              ))}
            </ol>
          )}
        </footer>
      </div>
    </EditeurContexte.Provider>
  );
}
