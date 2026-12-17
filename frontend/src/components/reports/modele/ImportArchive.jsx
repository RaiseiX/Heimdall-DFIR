import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { modelesAPI } from './modelesAPI';

const TAILLE_MAX = 50 * 1024 * 1024;
const CODES = new Set(['archive_invalide', 'docx_invalide', 'archive_entree_inconnue', 'archive_format', 'archive_asset_altere', 'archive_asset_manquant', 'docx_trop_entrees', 'docx_decompression', 'docx_chemin', 'modeles_max', 'nom_invalide', 'caractere_interdit']);
const STATUTS = { 403: 'interdit', 413: 'trop_gros', 429: 'trop_de_demandes', 409: 'modeles_max' };

function sansExtension(nom) {
  return nom.replace(/(\.heimdall-template)?\.zip$/i, '');
}

function codeErreur(err) {
  const code = err?.response?.data?.code;
  if (CODES.has(code)) return code;
  return STATUTS[err?.response?.status] || 'echec';
}

function delaiAttente(err) {
  const n = Number.parseInt(err?.response?.headers?.['retry-after'], 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

export default function ImportArchive({ onImporte }) {
  const { t } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.import_archive.${c}`, o);
  const entree = useRef(null);
  const [fichier, setFichier] = useState(null);
  const [nom, setNom] = useState('');
  const [envoi, setEnvoi] = useState(false);
  const [erreur, setErreur] = useState(null);
  const [attente, setAttente] = useState(null);

  const choisir = (ev) => {
    const f = ev.target.files?.[0];
    if (ev.target.value !== undefined) ev.target.value = '';
    if (!f) return;
    if (!/\.zip$/i.test(f.name)) { setFichier(null); setErreur('extension'); return; }
    if (f.size > TAILLE_MAX) { setFichier(null); setErreur('trop_gros'); return; }
    setErreur(null);
    setFichier(f);
    setNom(sansExtension(f.name));
  };

  const annuler = () => { setFichier(null); setErreur(null); setNom(''); };

  const envoyer = async () => {
    setEnvoi(true);
    setErreur(null);
    try {
      const { data } = await modelesAPI.importerArchive(fichier, nom);
      setFichier(null);
      onImporte(data.template);
    } catch (err) {
      const c = codeErreur(err);
      const d = c === 'trop_de_demandes' ? delaiAttente(err) : null;
      setAttente(d);
      setErreur(d ? 'trop_de_demandes_delai' : c);
    } finally {
      setEnvoi(false);
    }
  };

  return (
    <div className="fl-mod-import">
      <input ref={entree} type="file" accept=".zip,.heimdall-template.zip" hidden onChange={choisir} />
      {!fichier && (
        <button type="button" className="fl-mod-action" disabled={envoi} onClick={() => entree.current?.click()}>{k('action')}</button>
      )}
      {fichier && (
        <div className="fl-mod-import-form">
          <label className="fl-mod-champ">
            <span className="fl-mod-libelle">{k('nom')}</span>
            <input type="text" className="fl-mod-saisie" value={nom} maxLength={120} disabled={envoi} onChange={(ev) => setNom(ev.target.value)} />
          </label>
          <p className="fl-mod-aide fl-mod-import-avis">{k('avis')}</p>
          <span className="fl-mod-ligne">
            <button type="button" className="fl-mod-action fl-mod-action-forte" disabled={envoi} onClick={envoyer}>{k('envoyer')}</button>
            <button type="button" className="fl-mod-action" disabled={envoi} onClick={annuler}>{k('annuler')}</button>
          </span>
        </div>
      )}
      {envoi && <p className="fl-mod-aide" role="status">{k('en_cours')}</p>}
      {erreur && <p className="fl-mod-erreur" role="alert">{k(`erreur.${erreur}`, { secondes: attente })}</p>}
    </div>
  );
}
