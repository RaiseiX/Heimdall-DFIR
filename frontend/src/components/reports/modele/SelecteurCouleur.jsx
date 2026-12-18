import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { contrasteBlanc, depuisHsl, hexValide, lisibleSurBlanc, palettes, versHsl } from './couleurs';

const fixer = (el, nom, v) => { if (el) el.style.setProperty(nom, v); };

export default function SelecteurCouleur({ titre, valeur, onChoisir, onFermer, palette }) {
  const { t, i18n } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.couleur.${c}`, o);
  const [hex, setHex] = useState(hexValide(valeur) || '#1f3a5f');
  const [saisie, setSaisie] = useState(hex);
  const [h, s, l] = versHsl(hex);
  const racine = useRef(null);

  useEffect(() => {
    racine.current?.querySelector('input')?.focus();
    const touche = (e) => { if (e.key === 'Escape') { e.stopPropagation(); onFermer(); } };
    const el = racine.current;
    el?.addEventListener('keydown', touche);
    return () => el?.removeEventListener('keydown', touche);
  }, [onFermer]);

  const definir = (c) => { setHex(c); setSaisie(c); };
  const ratio = contrasteBlanc(hex).toLocaleString(i18n.language, { maximumFractionDigits: 1, minimumFractionDigits: 1 });
  const lisible = lisibleSurBlanc(hex);
  const curseur = (cle, max, v, pas, calcul) => (
    <label className="fl-mod-curseur">
      <span>{k(cle)}</span>
      <input type="range" min={0} max={max} step={pas} value={Math.round(v)} onChange={(e) => definir(calcul(Number(e.target.value)))} />
      <span className="fl-mod-mono">{Math.round(v)}</span>
    </label>
  );

  return (
    <div className="fl-mod-selecteur" role="dialog" aria-label={titre} ref={racine}>
      <div className="fl-mod-selecteur-tete">
        <span className="fl-mod-pastille fl-mod-pastille-grande" ref={(el) => fixer(el, '--pastille', hex)} />
        <label className="fl-mod-champ fl-mod-champ-court">
          <span className="fl-mod-libelle">{k('hex')}</span>
          <input
            className="fl-mod-saisie fl-mod-mono"
            value={saisie}
            maxLength={7}
            onChange={(e) => { setSaisie(e.target.value); const v = hexValide(e.target.value); if (v) setHex(v); }}
          />
        </label>
      </div>
      {curseur('teinte', 360, h, 1, (v) => depuisHsl(v, s, l))}
      {curseur('intensite', 100, s * 100, 1, (v) => depuisHsl(h, v / 100, l))}
      {curseur('clarte', 100, l * 100, 1, (v) => depuisHsl(h, s, v / 100))}
      <p className={lisible ? 'fl-mod-aide' : 'fl-mod-aide fl-mod-avertir'}>
        {k('contraste', { ratio, verdict: lisible ? k('lisible') : k('faible') })}
      </p>
      {palettes(hex).map((p) => (
        <div key={p.cle} className="fl-mod-palette">
          <span className="fl-mod-aide">{k(p.cle)}</span>
          <div className="fl-mod-nuancier">
            {p.couleurs.map((c, i) => (
              <button
                key={`${c}-${i}`}
                type="button"
                className="fl-mod-nuance"
                title={c}
                aria-label={c}
                aria-pressed={c === hex}
                ref={(el) => fixer(el, '--pastille', c)}
                onClick={() => definir(c)}
              />
            ))}
          </div>
          {palette && p.cle !== 'nuances' && (
            <button type="button" className="fl-mod-action" onClick={() => palette(p.couleurs)}>{k('appliquer', { nom: k(p.cle) })}</button>
          )}
        </div>
      ))}
      <div className="fl-mod-selecteur-pied">
        <button type="button" className="fl-mod-action" onClick={onFermer}>{t('modeleEditeur.fermer')}</button>
        <button type="button" className="fl-mod-action fl-mod-action-forte" onClick={() => onChoisir(hex)}>{k('choisir')}</button>
      </div>
    </div>
  );
}
