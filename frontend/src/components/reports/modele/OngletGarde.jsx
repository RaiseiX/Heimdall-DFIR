import { useTranslation } from 'react-i18next';
import { ChampCouleur, ChampNombre, ChampTexte, Choix } from './Champs';
import { useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';
import DepotImage from './DepotImage';

const LOGOS_MAX = 8;
const MM_PAR_PX_96 = 25.4 / 96;

export default function OngletGarde() {
  const { t } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.garde.${c}`, o);
  const { etat, modifier, modifiable } = useEditeur();
  const cheminLogos = ['identite', 'pages', 'garde', 'logos'];
  const logos = lireChemin(etat.courant, cheminLogos) || [];

  const ajouter = (depot) => {
    if (logos.length >= LOGOS_MAX) return;
    const largeur = Math.min(60, Math.max(10, Math.round(depot.largeur * MM_PAR_PX_96)));
    modifier(cheminLogos, [...logos, { asset: depot.sha256, x_mm: 20, y_mm: 20, largeur_mm: largeur }], k('logos'));
  };
  const cheminFond = ['identite', 'pages', 'garde', 'garde', 'fond'];
  const fond = lireChemin(etat.courant, cheminFond);
  const typeFond = fond?.type ?? 'blanc';
  const accent = lireChemin(etat.courant, ['style', 'accent']);
  const choisirFond = (v) => {
    if (v === 'blanc') modifier(cheminFond, undefined, k('fond'));
    else if (v === 'couleur') modifier(cheminFond, { type: 'couleur', couleur: fond?.couleur || accent || '#1f3a5f' }, k('fond'));
  };
  const retirer = (i) => modifier(cheminLogos, logos.filter((_, j) => j !== i), k('logos'));

  return (
    <div className="fl-mod-ruban">
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('identite')}</span>
        <ChampTexte chemin={['identite', 'organisation']} libelle={k('organisation')} max={120} />
        <ChampTexte chemin={['identite', 'classification']} libelle={k('classification')} max={60} />
      </section>
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('textes')}</span>
        <ChampTexte chemin={['identite', 'pages', 'garde', 'garde', 'titre']} libelle={k('titre')} max={200} />
        <ChampTexte chemin={['identite', 'pages', 'garde', 'garde', 'sous_titre']} libelle={k('sous_titre')} max={200} />
      </section>
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('fond')}</span>
        <div className="fl-mod-segment" role="group" aria-label={k('fond')}>
          {[['blanc', 'fond_blanc'], ['couleur', 'fond_couleur'], ['image', 'fond_image']].map(([v, cle]) => (
            <button key={v} type="button" className="fl-mod-option" aria-pressed={typeFond === v} disabled={!modifiable || v === 'image'} onClick={() => choisirFond(v)}>{k(cle)}</button>
          ))}
        </div>
        {typeFond === 'couleur' && <ChampCouleur chemin={[...cheminFond, 'couleur']} libelle={k('fond_couleur')} />}
        {modifiable && (
          <DepotImage libelle={k('fond_choisir')} onDepose={(depot) => modifier(cheminFond, { type: 'image', asset: depot.sha256, ajustement: 'couvrir' }, k('fond'))} />
        )}
        <Choix
          chemin={['identite', 'pages', 'garde', 'garde', 'bloc_affaire']}
          libelle={k('bloc_affaire')}
          options={[[true, k('affiche')], [false, k('masque')]]}
          defaut
        />
        <span className="fl-mod-aide">{k('bloc_aide')}</span>
      </section>
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('logos')} · {k('logos_compte', { n: logos.length, max: LOGOS_MAX })}</span>
        {modifiable && <DepotImage libelle={k('ajouter_logo')} aide={k('logo_aide')} onDepose={ajouter} desactive={logos.length >= LOGOS_MAX} />}
        <ol className="fl-mod-liste">
          {logos.map((l, i) => (
            <li key={`${l.asset}-${i}`} className="fl-mod-ligne">
              <span className="fl-mod-mono fl-mod-aide">{String(l.asset).slice(0, 12)}…</span>
              <ChampNombre chemin={[...cheminLogos, i, 'largeur_mm']} libelle={k('largeur')} min={1} max={300} />
              <ChampNombre chemin={[...cheminLogos, i, 'x_mm']} libelle={k('x')} min={0} max={300} />
              <ChampNombre chemin={[...cheminLogos, i, 'y_mm']} libelle={k('y')} min={0} max={400} />
              {modifiable && <button type="button" className="fl-mod-action" onClick={() => retirer(i)}>{k('retirer')}</button>}
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
