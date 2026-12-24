import { useState } from 'react';
import { ArrowDown, ArrowUp } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { SECTIONS_EDITEUR, libelleSection } from '../editor/sections';
import { ChampTexte } from './Champs';
import { SECTIONS_DONNEES, useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';
import { TEMPLATE_KEYS } from '../sections/customSections';
import { RENDU_INTEGRE } from '../style/planModele';
import ReusableBlocks, { swap } from './ReusableBlocks';

const SECTIONS_MAX = 50;

// A key freed by a removed section comes back last: reports may still hold text under it.
export function nextTemplateKey(sections) {
  const used = new Set(sections.map((s) => s.cle));
  const last = Math.max(-1, ...TEMPLATE_KEYS.map((key, i) => (used.has(key) ? i : -1)));
  const from = (last + 1) % TEMPLATE_KEYS.length;
  return [...TEMPLATE_KEYS.slice(from), ...TEMPLATE_KEYS.slice(0, from)].find((key) => !used.has(key)) || null;
}

function nouvelleCle(sections) {
  const prises = new Set(sections.map((s) => s.cle));
  let n = sections.length + 1;
  while (prises.has(`section_${n}`)) n += 1;
  return `section_${n}`;
}

export default function OngletStructure() {
  const { t } = useTranslation();
  const k = (c) => t(`modeleEditeur.structure.${c}`);
  const { etat, modifier, modifiable } = useEditeur();
  const [choixOuvert, setChoixOuvert] = useState(false);
  const sections = lireChemin(etat.courant, ['structure', 'sections']) || [];
  const donnees = lireChemin(etat.courant, ['structure', 'sections_donnees']) ?? SECTIONS_DONNEES;
  const ecrireSections = (liste) => modifier(['structure', 'sections'], liste, k('sections'));
  const ecrireDonnees = (liste) => modifier(['structure', 'sections_donnees'], liste, k('donnees'));

  const bouger = (i, d) => { const l = swap(sections, i, d); if (l) ecrireSections(l); };
  const clavier = (i) => (e) => {
    if (!modifiable || !e.altKey || (e.key !== 'ArrowUp' && e.key !== 'ArrowDown')) return;
    e.preventDefault();
    bouger(i, e.key === 'ArrowUp' ? -1 : 1);
  };
  const basculerObligatoire = (i) => {
    const s = { ...sections[i] };
    if (s.obligatoire) delete s.obligatoire; else s.obligatoire = true;
    ecrireSections(sections.map((x, j) => (j === i ? s : x)));
  };
  const libelle = (cle) => libelleSection((c) => t(`casedetail.redaction.${c}`), cle);
  const utilisees = new Set(sections.map((s) => s.cle));
  const libres = SECTIONS_EDITEUR.filter((cle) => !utilisees.has(cle));
  const plein = sections.length >= SECTIONS_MAX;
  const isWritten = (s) => SECTIONS_EDITEUR.includes(s.cle) || s.editable === true;
  const nextKey = nextTemplateKey(sections);
  const ajouterRedigee = (cle) => {
    setChoixOuvert(false);
    ecrireSections([...sections, { cle, titre: libelle(cle) }]);
  };
  const basculerDonnee = (cle) => {
    ecrireDonnees(donnees.includes(cle) ? donnees.filter((x) => x !== cle) : [...donnees, cle]);
  };

  return (
    <div className="fl-mod-ruban fl-mod-ruban-liste">
      <section className="fl-mod-groupe fl-mod-groupe-large">
        <span className="fl-mod-titre-groupe">{k('sections')}</span>
        {sections.length === 0 && <span className="fl-mod-aide" data-no-section>{k(etat.courant.rendu === RENDU_INTEGRE ? 'standard_sections' : 'no_section')}</span>}
        <ol className="fl-mod-liste">
          {sections.map((s, i) => (
            <li key={s.cle} className="fl-mod-section" onKeyDown={clavier(i)}>
              <span className="fl-mod-mono fl-mod-aide">{i + 1}</span>
              <ChampTexte chemin={['structure', 'sections', i, 'titre']} libelle={k('titre')} max={120} />
              {s.editable === true
                ? <ChampTexte chemin={['structure', 'sections', i, 'starter_text']} libelle={k('starter_text')} max={5000} multiligne aide={k('starter_text_help')} />
                : SECTIONS_EDITEUR.includes(s.cle)
                ? <span className="fl-mod-aide">{k('redigee')}</span>
                : <ChampTexte chemin={['structure', 'sections', i, 'texte_fixe']} libelle={k('texte_fixe')} max={5000} multiligne aide={k('texte_fixe_aide')} />}
              {modifiable && (
                <div className="fl-mod-segment">
                  {isWritten(s) && (
                    <button type="button" className="fl-mod-option" aria-pressed={s.obligatoire === true} onClick={() => basculerObligatoire(i)}>{k('obligatoire')}</button>
                  )}
                  <button type="button" className="fl-mod-option" disabled={i === 0} onClick={() => bouger(i, -1)}>{k('monter')}</button>
                  <button type="button" className="fl-mod-option" disabled={i === sections.length - 1} onClick={() => bouger(i, 1)}>{k('descendre')}</button>
                  <button type="button" className="fl-mod-option" onClick={() => ecrireSections(sections.filter((_, j) => j !== i))}>{k('retirer')}</button>
                </div>
              )}
            </li>
          ))}
        </ol>
        {modifiable && (
          <>
            <span className="fl-mod-segment">
              <button type="button" className="fl-mod-action" disabled={plein || libres.length === 0} aria-expanded={choixOuvert} onClick={() => setChoixOuvert((v) => !v)}>{k('ajouter_redigee')}</button>
              <button type="button" className="fl-mod-action" data-add-editable disabled={plein || !nextKey} onClick={() => ecrireSections([...sections, { cle: nextKey, titre: k('nouvelle'), editable: true, starter_text: '' }])}>{k('add_editable')}</button>
              <button
                type="button"
                className="fl-mod-action"
                disabled={plein}
                onClick={() => ecrireSections([...sections, { cle: nouvelleCle(sections), titre: k('nouvelle'), texte_fixe: '' }])}
              >
                {k('ajouter_texte_fixe')}
              </button>
            </span>
            {choixOuvert && !plein && libres.length > 0 && (
              <span className="fl-mod-segment" role="group" aria-label={k('choisir_section')} data-choix-section>
                {libres.map((cle) => (
                  <button key={cle} type="button" className="fl-mod-option" onClick={() => ajouterRedigee(cle)}>{libelle(cle)}</button>
                ))}
              </span>
            )}
            <span className="fl-mod-aide">{k('clavier')}</span>
          </>
        )}
      </section>
      <ReusableBlocks />
      <section className="fl-mod-groupe">
        <span className="fl-mod-titre-groupe">{k('donnees')}</span>
        <span className="fl-mod-aide">{k('donnees_aide')}</span>
        <ol className="fl-mod-liste">
          {[...donnees, ...SECTIONS_DONNEES.filter((x) => !donnees.includes(x))].map((cle) => {
            const actif = donnees.includes(cle);
            const i = donnees.indexOf(cle);
            return (
              <li key={cle} className="fl-mod-ligne">
                <label className="fl-mod-case">
                  <input type="checkbox" checked={actif} disabled={!modifiable} onChange={() => basculerDonnee(cle)} />
                  <span>{t(`modeleEditeur.structure.donnees_noms.${cle}`)}</span>
                </label>
                {modifiable && actif && (
                  <span className="fl-mod-segment">
                    <button type="button" className="fl-mod-option" disabled={i === 0} aria-label={`${k('monter')} ${cle}`} onClick={() => ecrireDonnees(swap(donnees, i, -1))}><ArrowUp size={14} aria-hidden="true" /></button>
                    <button type="button" className="fl-mod-option" disabled={i === donnees.length - 1} aria-label={`${k('descendre')} ${cle}`} onClick={() => ecrireDonnees(swap(donnees, i, 1))}><ArrowDown size={14} aria-hidden="true" /></button>
                  </span>
                )}
              </li>
            );
          })}
        </ol>
      </section>
    </div>
  );
}
