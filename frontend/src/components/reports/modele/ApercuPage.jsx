import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { lireChemin } from './etatEditeur';
import { hexValide, lisibleSurBlanc } from './couleurs';
import { modelesAPI } from './modelesAPI';

const PX_PAR_MM = 2;
const RE_CHAMP = /\{\{([^{}]*)\}\}/g;

function fondDe(bande) {
  const f = bande?.fond;
  if (f?.type === 'couleur') return hexValide(f.couleur);
  if (f?.type === 'degrade') return hexValide(f.de);
  return null;
}

function useImages(templateId, shas) {
  const [urls, setUrls] = useState({});
  const cle = [...new Set(shas)].sort().join(',');
  useEffect(() => {
    let actif = true;
    const crees = [];
    const liste = cle ? cle.split(',') : [];
    Promise.all(liste.map((sha) => modelesAPI.logo(templateId, sha)
      .then(({ data }) => { const u = URL.createObjectURL(data); crees.push(u); return [sha, u]; })
      .catch(() => [sha, null])))
      .then((paires) => { if (actif) setUrls(Object.fromEntries(paires)); });
    return () => { actif = false; crees.forEach((u) => URL.revokeObjectURL(u)); };
  }, [templateId, cle]);
  return urls;
}

const varsSur = (vars) => (el) => {
  if (!el) return;
  for (const [n, v] of Object.entries(vars)) {
    if (v === null || v === undefined) el.style.removeProperty(n); else el.style.setProperty(n, String(v));
  }
};

export default function ApercuPage({ contenu, variante, templateId }) {
  const { t } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.${c}`, o);
  const page = lireChemin(contenu, ['identite', 'pages', variante]) || {};
  const logos = Array.isArray(page.logos) ? page.logos : [];
  const fondGarde = variante === 'garde' ? page.garde?.fond : null;
  const fonds = [page.entete?.fond, page.pied?.fond, fondGarde].filter((f) => f?.type === 'image').map((f) => f.asset);
  const images = useImages(templateId, [...logos.map((l) => l.asset), ...fonds].filter((s) => /^[0-9a-f]{64}$/.test(s)));
  const racine = useRef(null);

  const exemple = (texte) => String(texte || '').replace(RE_CHAMP, (_, nom) => k('apercu.exemple', { nom: t(`modeleEditeur.bandes.champs.${nom}`, { defaultValue: nom }) }));
  const accent = hexValide(lireChemin(contenu, ['style', 'accent'])) || '#1f3a5f';
  const filigrane = lireChemin(contenu, ['identite', 'filigrane']) || {};
  const opacite = typeof filigrane.opacite === 'number' && filigrane.opacite > 0 ? filigrane.opacite : 0.12;

  useEffect(() => {
    varsSur({
      '--apercu-accent': accent,
      '--apercu-corps': hexValide(lireChemin(contenu, ['style', 'corps', 'couleur'])) || '#1d2330',
      '--apercu-filigrane': opacite,
      '--page-fond': fondGarde?.type === 'couleur' ? hexValide(fondGarde.couleur) : null,
      '--page-image': fondGarde?.type === 'image' && images[fondGarde.asset] ? `url("${images[fondGarde.asset]}")` : null,
    })(racine.current);
  }, [accent, contenu, opacite, fondGarde, images]);
  const couleurPage = fondGarde?.type === 'couleur' ? hexValide(fondGarde.couleur) : null;
  const surPage = couleurPage && lisibleSurBlanc(couleurPage) ? 'clair' : undefined;

  const bande = (nom) => {
    const b = page[nom];
    if (!b) return null;
    const fond = fondDe(b);
    const image = b.fond?.type === 'image' ? images[b.fond.asset] : null;
    const texteClair = fond ? lisibleSurBlanc(fond) : Boolean(image);
    const couleurTexte = hexValide(b.texte?.couleur);
    const taille = typeof b.texte?.taille_pt === 'number' ? b.texte.taille_pt : null;
    return (
      <div
        className={`fl-apercu-bande fl-apercu-${nom}`}
        data-texte={texteClair ? 'clair' : 'sombre'}
        data-filet={typeof b.filet_pt === 'number' && b.filet_pt > 0 ? 'oui' : undefined}
        ref={varsSur({
          '--bande-h': `${Math.max(0, Number(b.hauteur_mm) || 0) * PX_PAR_MM}px`,
          '--bande-fond': fond || 'transparent',
          '--bande-image': image ? `url("${image}")` : 'none',
          '--bande-ajustement': b.fond?.ajustement === 'contenir' ? 'contain' : 'cover',
          '--bande-texte': couleurTexte,
          '--bande-taille': taille ? `${taille * 0.75}px` : null,
          '--bande-filet': typeof b.filet_pt === 'number' && b.filet_pt > 0 ? `${Math.max(1, Math.round(b.filet_pt))}px` : null,
        })}
      >
        {['gauche', 'centre', 'droite'].map((z) => <span key={z} className={`fl-apercu-zone-${z}`}>{exemple(b.zones?.[z])}</span>)}
      </div>
    );
  };

  return (
    <figure className="fl-apercu" data-fond={fondGarde?.type} data-texte-page={surPage} aria-label={k('apercu.libelle', { variante: k(`variantes.${variante}`) })} ref={racine}>
      {bande('entete')}
      <div className="fl-apercu-corps">
        {variante === 'garde' ? (
          <>
            <span className="fl-apercu-organisation">{lireChemin(contenu, ['identite', 'organisation']) || ''}</span>
            <span className="fl-apercu-titre">{exemple(page.garde?.titre)}</span>
            <span className="fl-apercu-sous-titre">{exemple(page.garde?.sous_titre)}</span>
            <span className="fl-apercu-classification">{lireChemin(contenu, ['identite', 'classification']) || ''}</span>
            {page.garde?.bloc_affaire !== false && (
              <dl className="fl-apercu-infos">
                {['affaire', 'auteur', 'date', 'version'].map((c) => (
                  <div key={c}><dt>{t(`modeleEditeur.bandes.champs.${c}`)}</dt><dd>{k('apercu.exemple', { nom: t(`modeleEditeur.bandes.champs.${c}`) })}</dd></div>
                ))}
              </dl>
            )}
          </>
        ) : (
          <>
            <span className="fl-apercu-h1">{k('apercu.titre_section')}</span>
            <p>{k('apercu.paragraphe')}</p>
          </>
        )}
      </div>
      {logos.map((l, i) => (images[l.asset] ? (
        <img
          key={`${l.asset}-${i}`}
          className="fl-apercu-logo"
          alt=""
          src={images[l.asset]}
          ref={varsSur({ '--logo-x': `${l.x_mm * PX_PAR_MM}px`, '--logo-y': `${l.y_mm * PX_PAR_MM}px`, '--logo-l': `${l.largeur_mm * PX_PAR_MM}px` })}
        />
      ) : null))}
      <span className="fl-apercu-filigrane" aria-hidden="true">{filigrane.texte_brouillon || k('filigrane.defaut')}</span>
      {bande('pied')}
    </figure>
  );
}
