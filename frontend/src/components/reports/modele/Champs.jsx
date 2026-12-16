import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';
import { cleChamp } from './collab/carteModele';
import SelecteurCouleur from './SelecteurCouleur';
import { hexValide } from './couleurs';

function initiales(nom) {
  const mots = String(nom || '').trim().split(/\s+/).filter(Boolean);
  if (mots.length === 0) return '?';
  return mots.slice(0, 2).map((m) => Array.from(m)[0]).join('').toUpperCase();
}

function useChamp(chemin) {
  const { etat, modifier, modifiable, saisieActive, erreurs, presence, definirChamp, finSaisie } = useEditeur();
  const cle = chemin.join('.');
  const cleCarte = cleChamp(etat.courant, chemin);
  return {
    valeur: lireChemin(etat.courant, chemin),
    erreur: erreurs[cle],
    modifiable: saisieActive ?? modifiable,
    presents: (cleCarte && presence?.[cleCarte]) || [],
    entrer: () => { if (cleCarte && definirChamp) definirChamp(cleCarte); },
    sortir: () => { if (finSaisie) finSaisie(); if (definirChamp) definirChamp(null); },
    ecrire: (v, libelle) => modifier(chemin, v, libelle),
  };
}

function Presents({ presents }) {
  const { t } = useTranslation();
  if (presents.length === 0) return null;
  const noms = presents.map((p) => p.nom).join(', ');
  return (
    <span className="fl-mod-presence" role="img" aria-label={t('modeleEditeur.presence.sur_le_champ', { noms })} title={noms}>
      {presents.map((p) => (
        <span key={p.clientId} className={`fl-mod-initiales fl-mod-teinte-${Number.isInteger(p.teinte) ? Math.abs(p.teinte) % 8 : 7}`}>{initiales(p.nom)}</span>
      ))}
    </span>
  );
}

function EnTete({ libelle, aide, presents }) {
  return (
    <span className="fl-mod-libelle-ligne">
      <span className="fl-mod-libelle">{libelle}{aide && <span className="fl-mod-aide"> · {aide}</span>}</span>
      <Presents presents={presents} />
    </span>
  );
}

function Erreur({ id, message }) {
  if (!message) return null;
  return <span id={id} className="fl-mod-erreur" role="alert">{message}</span>;
}

export function ChampTexte({ chemin, libelle, max, multiligne = false, aide, onFocus, inputRef }) {
  const { valeur, erreur, modifiable, presents, entrer, sortir, ecrire } = useChamp(chemin);
  const id = useId();
  const Balise = multiligne ? 'textarea' : 'input';
  return (
    <label className="fl-mod-champ" htmlFor={id}>
      <EnTete libelle={libelle} presents={presents} />
      <Balise
        id={id}
        ref={inputRef}
        className={multiligne ? 'fl-mod-zone' : 'fl-mod-saisie'}
        value={typeof valeur === 'string' ? valeur : ''}
        maxLength={max}
        readOnly={!modifiable}
        aria-invalid={erreur ? 'true' : undefined}
        aria-describedby={erreur ? `${id}-e` : undefined}
        onFocus={(e) => { entrer(); if (onFocus) onFocus(e); }}
        onBlur={sortir}
        onChange={(e) => ecrire(e.target.value, libelle)}
      />
      {aide && <span className="fl-mod-aide">{aide}</span>}
      <Erreur id={`${id}-e`} message={erreur} />
    </label>
  );
}

export function ChampNombre({ chemin, libelle, min, max, pas = 1, defaut }) {
  const { valeur, erreur, modifiable, presents, entrer, sortir, ecrire } = useChamp(chemin);
  const id = useId();
  const affiche = typeof valeur === 'number' ? valeur : (defaut ?? '');
  return (
    <label className="fl-mod-champ fl-mod-champ-court" htmlFor={id}>
      <EnTete libelle={libelle} presents={presents} />
      <input
        id={id}
        type="number"
        className="fl-mod-saisie fl-mod-nombre"
        value={affiche}
        min={min}
        max={max}
        step={pas}
        readOnly={!modifiable}
        aria-invalid={erreur ? 'true' : undefined}
        onFocus={entrer}
        onBlur={sortir}
        onChange={(e) => {
          if (e.target.value === '') { ecrire(undefined, libelle); return; }
          const n = Number(e.target.value);
          if (Number.isFinite(n)) ecrire(n, libelle);
        }}
      />
      <Erreur id={`${id}-e`} message={erreur} />
    </label>
  );
}

export function Choix({ chemin, libelle, options, defaut }) {
  const { valeur, modifiable, presents, ecrire } = useChamp(chemin);
  const courant = valeur ?? defaut;
  return (
    <div className="fl-mod-champ" role="group" aria-label={libelle}>
      <EnTete libelle={libelle} presents={presents} />
      <div className="fl-mod-segment">
        {options.map(([v, texte]) => (
          <button
            key={String(v)}
            type="button"
            className="fl-mod-option"
            aria-pressed={courant === v}
            disabled={!modifiable}
            onClick={() => ecrire(v, libelle)}
          >
            {texte}
          </button>
        ))}
      </div>
    </div>
  );
}

export function ChampCouleur({ chemin, libelle, aide, defaut = '#1f3a5f', palette }) {
  const { t } = useTranslation();
  const { valeur, erreur, modifiable, presents, ecrire } = useChamp(chemin);
  const [ouvert, setOuvert] = useState(false);
  const hex = hexValide(valeur);
  return (
    <div className="fl-mod-champ fl-mod-couleur-champ">
      <EnTete libelle={libelle} aide={aide} presents={presents} />
      <button
        type="button"
        className="fl-mod-couleur-bouton"
        aria-expanded={ouvert}
        disabled={!modifiable}
        onClick={() => setOuvert((o) => !o)}
      >
        <span className="fl-mod-pastille" data-couleur={hex || ''} ref={(el) => el && el.style.setProperty('--pastille', hex || 'transparent')} />
        <span className="fl-mod-mono">{hex || t('modeleEditeur.couleur.aucune')}</span>
      </button>
      {ouvert && (
        <SelecteurCouleur
          titre={libelle}
          valeur={hex || defaut}
          palette={palette}
          onChoisir={(c) => { ecrire(c, libelle); setOuvert(false); }}
          onFermer={() => setOuvert(false)}
        />
      )}
      {erreur && <span className="fl-mod-erreur" role="alert">{erreur}</span>}
    </div>
  );
}
