import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Spinner } from '../../ui';
import { reportsAPI } from '../../../utils/api';
import { optionsDeGeneration } from '../reportWriting';

export default function ApercuPdf({ caseId, doc, options, onChoiceRequired }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const [etat, setEtat] = useState({ statut: 'chargement', url: null, erreur: '' });
  const [essai, setEssai] = useState(0);
  const optionsRef = useRef(options);
  optionsRef.current = options;
  const choiceRef = useRef(onChoiceRequired);
  choiceRef.current = onChoiceRequired;
  const choiceMessageRef = useRef('');
  choiceMessageRef.current = t('casedetail.report_diffusion.pseudonym_choice_required');
  const messageRef = useRef('');
  messageRef.current = k('apercu_erreur');
  const occupeRef = useRef('');
  occupeRef.current = k('apercu_deja_en_cours');

  useEffect(() => {
    let annule = false;
    let url = null;
    setEtat({ statut: 'chargement', url: null, erreur: '' });
    (async () => {
      let blob;
      try {
        const reponse = await reportsAPI.apercu(caseId, { ...optionsDeGeneration(optionsRef.current), use_ai: false });
        blob = reponse.data;
      } catch (e) {
        if (annule) return;
        // Errors of a blob request carry their JSON body as a blob.
        const body = e?.response?.status === 409 && e.response.data?.text ? await e.response.data.text().then(JSON.parse).catch(() => null) : null;
        if (annule) return;
        const choice = body?.code === 'pseudonym_choice_required';
        const message = choice ? choiceMessageRef.current : e?.response?.status === 429 ? occupeRef.current : messageRef.current;
        if (choice) choiceRef.current?.();
        setEtat({ statut: 'erreur', url: null, erreur: message });
        return;
      }
      if (annule) return;
      if (!blob) {
        setEtat({ statut: 'erreur', url: null, erreur: messageRef.current });
        return;
      }
      url = window.URL.createObjectURL(new Blob([blob], { type: 'application/pdf' }));
      setEtat({ statut: 'pret', url, erreur: '' });
    })();
    return () => {
      annule = true;
      if (url) window.URL.revokeObjectURL(url);
    };
  }, [caseId, doc, essai]);

  if (etat.statut === 'chargement') {
    return <div className="fl-redac-apercu fl-redac-attente" role="status"><Spinner text={k('apercu_chargement')} /></div>;
  }
  if (etat.statut === 'erreur') {
    return (
      <div className="fl-redac-apercu fl-redac-apercu-erreur">
        <p role="alert">{etat.erreur}</p>
        <button type="button" className="fl-redac-action" onClick={() => setEssai((n) => n + 1)}>{k('apercu_reessayer')}</button>
      </div>
    );
  }
  return (
    <div className="fl-redac-apercu">
      <iframe className="fl-redac-apercu-cadre" title={k('apercu_titre')} src={etat.url} />
    </div>
  );
}
