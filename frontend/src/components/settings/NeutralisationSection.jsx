import { useCallback, useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { settingsAPI } from '../../utils/api';
import { currentUser } from '../../utils/auth';
import { SectionHead, Btn, Input, Skeletons } from './shared';

const VIDE = { domaines: [], plages: [] };
const CLES = ['domaines', 'plages'];

function ListeEditable({ cle, valeurs, editable, erreurs, onChange }) {
  const { t } = useTranslation();
  const k = (c, o) => t(`settings.neutralisation.${cle}.${c}`, o);
  const id = useId();
  const [saisie, setSaisie] = useState('');
  const ajouter = () => {
    const v = saisie.trim();
    if (!v || valeurs.includes(v)) return;
    onChange([...valeurs, v]);
    setSaisie('');
  };
  return (
    <section aria-labelledby={`${id}-t`} className="fl-neutr-liste">
      <h3 id={`${id}-t`} className="fl-neutr-titre">{k('titre')}</h3>
      <p className="fl-neutr-aide">{k('aide')}</p>
      {valeurs.length === 0 ? (
        <p className="fl-neutr-vide">{k('vide')}</p>
      ) : (
        <ul className="fl-neutr-valeurs">
          {valeurs.map((v) => (
            <li key={v} className="fl-neutr-ligne">
              <span className="fl-neutr-valeur">{v}</span>
              {editable && <Btn onClick={() => onChange(valeurs.filter((x) => x !== v))} title={k('retirer_valeur', { valeur: v })}>{t('settings.neutralisation.retirer')}</Btn>}
            </li>
          ))}
        </ul>
      )}
      {editable && (
        <div className="fl-neutr-ajout">
          <label htmlFor={`${id}-s`} className="fl-neutr-champ">
            {k('ajouter_libelle')}
            <Input
              id={`${id}-s`}
              value={saisie}
              maxLength={253}
              autoComplete="off"
              spellCheck={false}
              width={280}
              aria-invalid={erreurs.length ? 'true' : undefined}
              aria-describedby={erreurs.length ? `${id}-e` : undefined}
              onChange={(e) => setSaisie(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); ajouter(); } }}
            />
          </label>
          <Btn onClick={ajouter}>{t('settings.neutralisation.ajouter')}</Btn>
        </div>
      )}
      {erreurs.length > 0 && (
        <ul id={`${id}-e`} role="alert" className="fl-neutr-erreurs">
          {erreurs.map((e) => <li key={e.cle}>{e.texte}</li>)}
        </ul>
      )}
    </section>
  );
}

function erreursParListe(erreurs, brouillon) {
  const sortie = { domaines: [], plages: [] };
  for (const e of erreurs) {
    const m = /^(domaines|plages)(?:\[(\d+)\])?$/.exec(String(e?.chemin ?? ''));
    if (!m) continue;
    const valeur = m[2] === undefined ? undefined : brouillon[m[1]][Number(m[2])];
    sortie[m[1]].push({ cle: `${e.chemin}`, texte: valeur ? `${valeur} : ${e.message}` : String(e.message ?? '') });
  }
  return sortie;
}

export default function NeutralisationSection() {
  const { t } = useTranslation();
  const role = currentUser().role;
  const editable = role === 'team_lead' || role === 'admin';
  const [statut, setStatut] = useState('chargement');
  const [serveur, setServeur] = useState(VIDE);
  const [brouillon, setBrouillon] = useState(VIDE);
  const [erreurs, setErreurs] = useState([]);
  const [envoi, setEnvoi] = useState(false);
  const [message, setMessage] = useState(null);

  const charger = useCallback(() => {
    setStatut('chargement');
    return settingsAPI.getReportNeutralisation()
      .then((r) => {
        const c = { domaines: r.data?.confiance?.domaines || [], plages: r.data?.confiance?.plages || [] };
        setServeur(c);
        setBrouillon(c);
        setStatut('pret');
      })
      .catch(() => setStatut('erreur'));
  }, []);
  useEffect(() => { charger(); }, [charger]);

  const modifie = JSON.stringify(serveur) !== JSON.stringify(brouillon);

  const changer = (cle, valeurs) => {
    setBrouillon((b) => ({ ...b, [cle]: valeurs }));
    setErreurs([]);
    setMessage(null);
  };

  const enregistrer = async () => {
    setEnvoi(true);
    setMessage(null);
    try {
      const r = await settingsAPI.setReportNeutralisation(brouillon);
      const c = { domaines: r.data?.confiance?.domaines || [], plages: r.data?.confiance?.plages || [] };
      setServeur(c);
      setBrouillon(c);
      setErreurs([]);
      setMessage({ ok: true, texte: t('settings.neutralisation.enregistre') });
    } catch (err) {
      const liste = err?.response?.data?.erreurs;
      if (err?.response?.status === 400 && Array.isArray(liste)) {
        setErreurs(liste);
        setMessage({ ok: false, texte: t('settings.neutralisation.refuse') });
      } else {
        setMessage({ ok: false, texte: t('settings.neutralisation.echec') });
      }
    } finally {
      setEnvoi(false);
    }
  };

  const parListe = erreursParListe(erreurs, brouillon);

  return (
    <>
      <SectionHead title={t('settings.neutralisation.title')} desc={t('settings.neutralisation.desc')} />
      {statut === 'chargement' && <div role="status" aria-label={t('settings.neutralisation.chargement')}><Skeletons n={2} h={72} /></div>}
      {statut === 'erreur' && (
        <div role="alert" className="fl-neutr-ligne fl-neutr-panne">
          <span>{t('settings.neutralisation.erreur_chargement')}</span>
          <Btn onClick={charger}>{t('settings.neutralisation.reessayer')}</Btn>
        </div>
      )}
      {statut === 'pret' && (
        <>
          {!editable && <p className="fl-neutr-lecture">{t('settings.neutralisation.lecture_seule')}</p>}
          {CLES.map((cle) => (
            <ListeEditable key={cle} cle={cle} valeurs={brouillon[cle]} editable={editable} erreurs={parListe[cle]} onChange={(v) => changer(cle, v)} />
          ))}
          {editable && (
            <div className="fl-neutr-ligne fl-neutr-actions">
              <Btn variant="primary" disabled={!modifie || envoi} onClick={enregistrer}>{t('settings.neutralisation.enregistrer')}</Btn>
              {message && <span role={message.ok ? 'status' : 'alert'} className={message.ok ? 'fl-neutr-ok' : 'fl-neutr-ko'}>{message.texte}</span>}
            </div>
          )}
        </>
      )}
    </>
  );
}
