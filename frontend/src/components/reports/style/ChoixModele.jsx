import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { reportsAPI } from '../../../utils/api';
import AudienceTemplates from './AudienceTemplates';

const PAGES_MAX = 10;
const LIMITE_PAGE = 200;

async function chargerModeles() {
  const modeles = [];
  let curseur = null;
  for (let page = 0; page < PAGES_MAX; page += 1) {
    const params = curseur ? { limite: LIMITE_PAGE, curseur } : { limite: LIMITE_PAGE };
    const { data, headers } = await reportsAPI.listTemplates(params);
    if (Array.isArray(data)) modeles.push(...data.filter((m) => m && Number.isInteger(m.id) && typeof m.name === 'string'));
    const suivant = headers && headers['x-next-cursor'];
    if (!suivant) break;
    curseur = String(suivant);
  }
  return modeles;
}

const CODES_CONNUS = ['revision_id_invalide', 'revision_introuvable', 'brouillon_absent', 'modele_archive', 'limite_horaire'];

export default function ChoixModele({ caseId, modeleId, onChange, peutChoisir = true }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const [ouvert, setOuvert] = useState(false);
  const [liste, setListe] = useState({ statut: 'chargement', modeles: [] });
  const [action, setAction] = useState({ statut: 'repos', message: '' });
  const [essai, setEssai] = useState(0);
  const vivant = useRef(true);

  useEffect(() => {
    vivant.current = true;
    return () => { vivant.current = false; };
  }, []);

  useEffect(() => {
    if (!ouvert) return undefined;
    let actif = true;
    setListe({ statut: 'chargement', modeles: [] });
    chargerModeles().then((modeles) => {
      if (actif) setListe({ statut: 'pret', modeles });
    }).catch(() => {
      if (actif) setListe({ statut: 'erreur', modeles: [] });
    });
    return () => { actif = false; };
  }, [ouvert, essai]);

  const choisir = useCallback(async (valeur) => {
    setAction({ statut: 'en_cours', message: '' });
    try {
      let revisionId = null;
      if (valeur !== '') {
        const { data } = await reportsAPI.revisionsModele(Number(valeur), { limite: 1 });
        revisionId = Array.isArray(data) && data[0] ? data[0].id : null;
        if (!revisionId) throw Object.assign(new Error('revision'), { response: { data: { code: 'revision_introuvable' } } });
      }
      await reportsAPI.choisirModeleRapport(caseId, revisionId);
      if (!vivant.current) return;
      setAction({ statut: 'ok', message: '' });
      setOuvert(false);
      onChange();
    } catch (e) {
      if (!vivant.current) return;
      const code = e?.response?.data?.code;
      const cle = e?.response?.status === 403 ? 'reserve_responsables' : CODES_CONNUS.includes(code) ? code : 'defaut';
      setAction({ statut: 'erreur', message: k(`modele_changement_erreur.${cle}`) });
    }
  }, [caseId, onChange]);

  if (!peutChoisir) return null;

  return (
    <div className="fl-redac-choix-modele">
      <button type="button" className="fl-redac-action" aria-expanded={ouvert} onClick={() => setOuvert((v) => !v)}>{t('casedetail.redaction.editeur.modele_changer')}</button>
      {ouvert && liste.statut === 'chargement' && <span role="status">{k('modele_liste_chargement')}</span>}
      {ouvert && liste.statut === 'erreur' && (
        <span role="alert">
          {k('modele_liste_erreur')}{' '}
          <button type="button" className="fl-redac-action" onClick={() => setEssai((n) => n + 1)}>{k('reessayer')}</button>
        </span>
      )}
      {ouvert && liste.statut === 'pret' && (
        <label className="fl-redac-choix-modele-liste">
          <span>{k('modele_choisir')}</span>
          <select className="fl-redac-choix-modele-select" value={String(modeleId ?? '')} disabled={action.statut === 'en_cours'} onChange={(e) => choisir(e.target.value)}>
            <option value="">{k('modele_defaut')}</option>
            {liste.modeles.map((m) => <option key={m.id} value={String(m.id)}>{m.name}</option>)}
          </select>
        </label>
      )}
      {action.statut === 'en_cours' && <span role="status">{k('modele_changement_en_cours')}</span>}
      {action.statut === 'ok' && <span role="status">{k('modele_changement_ok')}</span>}
      {action.statut === 'erreur' && <span role="alert">{action.message}</span>}
      {ouvert && liste.statut === 'pret' && <AudienceTemplates caseId={caseId} templates={liste.modeles} />}
    </div>
  );
}
