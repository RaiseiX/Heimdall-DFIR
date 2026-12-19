import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { NodeViewWrapper, ReactNodeViewRenderer } from '@tiptap/react';
import { reportsAPI } from '../../../utils/api';
import { empreinteValide } from '../collab/imageRapport';

const TYPES_AFFICHABLES = ['image/png', 'image/jpeg'];
const EMPREINTE_COURTE = 8;

export default function VueImage({ node, extension }) {
  const { t } = useTranslation();
  const k = (cle) => t(`casedetail.redaction.editeur.${cle}`);
  const sha256 = node.attrs.sha256;
  const caseId = extension && extension.options ? extension.options.caseId : null;
  const [etat, setEtat] = useState({ statut: 'chargement', url: null });
  const cadre = useRef(null);
  const largeur = node.attrs.largeur;

  useLayoutEffect(() => {
    if (!cadre.current) return;
    if (largeur) cadre.current.style.setProperty('--fl-image-largeur', `${largeur}%`);
    else cadre.current.style.removeProperty('--fl-image-largeur');
  }, [largeur]);

  useEffect(() => {
    if (!empreinteValide(sha256) || !caseId) {
      setEtat({ statut: 'indisponible', url: null });
      return undefined;
    }
    setEtat({ statut: 'chargement', url: null });
    const controle = new AbortController();
    let actif = true;
    let url = null;
    reportsAPI.lireImage(caseId, sha256, { signal: controle.signal })
      .then((reponse) => {
        if (!actif) return;
        const blob = reponse && reponse.data;
        if (!blob || !TYPES_AFFICHABLES.includes(blob.type)) {
          setEtat({ statut: 'indisponible', url: null });
          return;
        }
        url = URL.createObjectURL(blob);
        setEtat({ statut: 'ok', url });
      })
      .catch(() => {
        if (actif) setEtat({ statut: 'indisponible', url: null });
      });
    return () => {
      actif = false;
      controle.abort();
      if (url) URL.revokeObjectURL(url);
    };
  }, [sha256, caseId]);

  const courte = typeof sha256 === 'string' ? sha256.slice(0, EMPREINTE_COURTE) : '';

  return (
    <NodeViewWrapper className="fl-image-corps">
      <div className="fl-image-cadre" ref={cadre} contentEditable={false}>
        {etat.statut === 'chargement' && (
          <div className="fl-image-etat" role="status">{k('image_chargement')}</div>
        )}
        {etat.statut === 'indisponible' && (
          <div className="fl-image-etat fl-image-indispo">
            <span>{k('image_indisponible')}</span>
            <code className="fl-image-empreinte">{courte}</code>
          </div>
        )}
        {etat.statut === 'ok' && (
          <img className="fl-image-img" src={etat.url} alt={node.attrs.legende || k('image_alt')} draggable={false} />
        )}
      </div>
    </NodeViewWrapper>
  );
}

export const attributsVueImage = ({ node }) => {
  const attributs = {};
  if (node.attrs.largeur) attributs['data-largeur'] = String(node.attrs.largeur);
  if (node.attrs.alignement) attributs['data-alignement'] = node.attrs.alignement;
  return attributs;
};

export const rendreVueImage = () => ReactNodeViewRenderer(VueImage, { className: 'fl-image-vue', attrs: attributsVueImage });
