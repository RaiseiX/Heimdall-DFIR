import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChampNombre, ChampTexte, Choix, ChampCouleur } from './Champs';
import { CHAMPS_DYNAMIQUES, useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';
import DepotImage from './DepotImage';
import { ChoixPolice } from './Polices';

function Bande({ variante, bande }) {
  const { t } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.bandes.${c}`, o);
  const { etat, modifier, modifiable } = useEditeur();
  const racine = ['identite', 'pages', variante, bande];
  const fond = lireChemin(etat.courant, [...racine, 'fond']);
  const type = fond?.type ?? 'aucun';
  const zones = useRef({});
  const [zoneActive, setZoneActive] = useState('gauche');

  const choisirFond = (v) => {
    if (v === 'aucun') modifier([...racine, 'fond'], undefined, k('fond'));
    else if (v === 'couleur') modifier([...racine, 'fond'], { type: 'couleur', couleur: fond?.couleur || fond?.de || '#1f3a5f' }, k('fond'));
  };

  const inserer = (nom) => {
    const chemin = [...racine, 'zones', zoneActive];
    const texte = lireChemin(etat.courant, chemin) || '';
    const el = zones.current[zoneActive];
    const pos = el && typeof el.selectionStart === 'number' ? el.selectionStart : texte.length;
    modifier(chemin, `${texte.slice(0, pos)}{{${nom}}}${texte.slice(pos)}`, k('champ'));
  };

  return (
    <section className="fl-mod-groupe" aria-label={k(bande)}>
      <span className="fl-mod-titre-groupe">{k(bande)}</span>
      <ChampNombre chemin={[...racine, 'hauteur_mm']} libelle={k('hauteur')} min={0} max={80} />
      <div className="fl-mod-champ" role="group" aria-label={k('fond')}>
        <span className="fl-mod-libelle">{k('fond')}</span>
        <div className="fl-mod-segment">
          {['aucun', 'couleur', 'image'].map((v) => (
            <button key={v} type="button" className="fl-mod-option" aria-pressed={type === v} disabled={!modifiable || v === 'image'} onClick={() => choisirFond(v)}>{k(v)}</button>
          ))}
        </div>
      </div>
      {type === 'degrade' && <p className="fl-mod-aide fl-mod-avertir">{k('degrade_ancien')}</p>}
      {type === 'couleur' && <ChampCouleur chemin={[...racine, 'fond', 'couleur']} libelle={k('couleur')} />}
      {modifiable && (
        <DepotImage
          libelle={k('image_choisir')}
          onDepose={(logo) => modifier([...racine, 'fond'], { type: 'image', asset: logo.sha256, ajustement: 'couvrir' }, k('fond'))}
        />
      )}
      {type === 'image' && (
        <Choix chemin={[...racine, 'fond', 'ajustement']} libelle={k('ajustement')} options={[['couvrir', k('couvrir')], ['contenir', k('contenir')]]} defaut="couvrir" />
      )}
      <Choix
        chemin={[...racine, 'filet_pt']}
        libelle={k('filet')}
        options={[[0, k('filet_non')], [0.5, k('filet_fin')], [1, k('filet_moyen')]]}
        defaut={0}
      />
      <div className="fl-mod-ligne">
        <ChoixPolice chemin={[...racine, 'texte', 'police']} libelle={k('police')} defaut={k('police_defaut')} />
        <ChampNombre chemin={[...racine, 'texte', 'taille_pt']} libelle={k('taille')} min={6} max={14} pas={0.5} />
        <ChampCouleur chemin={[...racine, 'texte', 'couleur']} libelle={k('couleur_texte')} defaut="#eef2f7" />
        {modifiable && lireChemin(etat.courant, [...racine, 'texte', 'couleur']) && (
          <button type="button" className="fl-mod-action" onClick={() => modifier([...racine, 'texte', 'couleur'], undefined, k('couleur_texte'))}>{k('couleur_auto')}</button>
        )}
      </div>
      <div className="fl-mod-ligne">
        {['gauche', 'centre', 'droite'].map((z) => (
          <ChampTexte
            key={z}
            chemin={[...racine, 'zones', z]}
            libelle={k(z)}
            max={200}
            onFocus={() => setZoneActive(z)}
            inputRef={(el) => { zones.current[z] = el; }}
          />
        ))}
      </div>
      {modifiable && (
        <div className="fl-mod-champ">
          <span className="fl-mod-libelle">{k('champ')} · {k(zoneActive)}</span>
          <div className="fl-mod-segment">
            {CHAMPS_DYNAMIQUES.map((c) => (
              <button key={c} type="button" className="fl-mod-option" title={`{{${c}}}`} onMouseDown={(e) => e.preventDefault()} onClick={() => inserer(c)}>{k(`champs.${c}`)}</button>
            ))}
          </div>
          <span className="fl-mod-aide">{k('champ_aide')}</span>
        </div>
      )}
    </section>
  );
}

export default function OngletBandes({ variante }) {
  const { t } = useTranslation();
  return (
    <div className="fl-mod-ruban">
      <Bande variante={variante} bande="entete" />
      <Bande variante={variante} bande="pied" />
      <section className="fl-mod-groupe">
        <ChampTexte chemin={['identite', 'pied_texte']} libelle={t('modeleEditeur.bandes.pied_texte')} max={500} multiligne />
      </section>
    </div>
  );
}
