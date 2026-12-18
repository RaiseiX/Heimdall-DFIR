import { useTranslation } from 'react-i18next';
import { ChampNombre, Choix, ChampCouleur } from './Champs';
import { useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';
import { ChoixPolice } from './Polices';

export default function OngletStyle() {
  const { t } = useTranslation();
  const k = (c) => t(`modeleEditeur.style.${c}`);
  const { etat, modifier } = useEditeur();
  const palette = lireChemin(etat.courant, ['style', 'palette']) || [];
  const appliquerPalette = (couleurs) => modifier(['style', 'palette'], couleurs.slice(0, 12), k('palette'));

  return (
    <div className="fl-mod-ruban">
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('page')}</span>
        <Choix chemin={['style', 'page', 'format']} libelle={k('format')} options={[['A4', 'A4'], ['Letter', 'Letter']]} defaut="A4" />
        <div className="fl-mod-ligne">
          {['haut', 'bas', 'gauche', 'droite'].map((c) => (
            <ChampNombre key={c} chemin={['style', 'page', 'marges_mm', c]} libelle={k(c)} min={5} max={60} />
          ))}
        </div>
      </section>
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('polices')}</span>
        <ChoixPolice chemin={['style', 'polices', 'corps']} libelle={k('police_corps')} defaut={k('police_defaut')} />
        <ChoixPolice chemin={['style', 'polices', 'titres']} libelle={k('police_titres')} defaut={k('police_defaut')} />
        <ChoixPolice chemin={['style', 'polices', 'mono']} libelle={k('police_mono')} defaut={k('police_defaut')} />
      </section>
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('corps')}</span>
        <div className="fl-mod-ligne">
          <ChampNombre chemin={['style', 'corps', 'taille_pt']} libelle={k('taille')} min={6} max={24} pas={0.5} />
          <ChampNombre chemin={['style', 'corps', 'interligne']} libelle={k('interligne')} min={0.8} max={3} pas={0.05} />
        </div>
        <ChampCouleur chemin={['style', 'corps', 'couleur']} libelle={k('couleur')} defaut="#1d2330" />
      </section>
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('titres')}</span>
        {['h1', 'h2', 'h3'].map((h) => (
          <div key={h} className="fl-mod-ligne">
            <span className="fl-mod-libelle fl-mod-mono">{h.toUpperCase()}</span>
            <ChampNombre chemin={['style', 'titres', h, 'taille_pt']} libelle={k('taille')} min={8} max={48} pas={0.5} />
            <Choix chemin={['style', 'titres', h, 'graisse']} libelle={k('graisse')} options={[['normale', k('normale')], ['grasse', k('grasse')]]} defaut="grasse" />
            <ChampCouleur chemin={['style', 'titres', h, 'couleur']} libelle={k('couleur')} />
          </div>
        ))}
      </section>
      <section className="fl-mod-groupe">
        <ChampCouleur chemin={['style', 'accent']} libelle={k('accent')} aide={k('accent_aide')} palette={appliquerPalette} />
        <span className="fl-mod-libelle">{k('palette')}</span>
        <div className="fl-mod-nuancier">
          {palette.map((c, i) => <span key={`${c}-${i}`} className="fl-mod-nuance" title={c} ref={(el) => el && el.style.setProperty('--pastille', c)} />)}
        </div>
      </section>
    </div>
  );
}
