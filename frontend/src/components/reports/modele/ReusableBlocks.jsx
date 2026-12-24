import { useTranslation } from 'react-i18next';
import { TONES } from '../collab/calloutTones.js';
import { TITLE_MAX, stripForbidden } from '../collab/label.js';
import { useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';
import '../sections/sections.css';

const BLOCKS_MAX = 30;

export function swap(list, i, step) {
  const j = i + step;
  if (j < 0 || j >= list.length) return null;
  const copy = [...list];
  [copy[i], copy[j]] = [copy[j], copy[i]];
  return copy;
}

function newId(blocks) {
  const used = new Set(blocks.map((b) => b.id));
  let n = blocks.length + 1;
  while (used.has(`block_${n}`)) n += 1;
  return `block_${n}`;
}

export default function ReusableBlocks() {
  const { t } = useTranslation();
  const k = (name, o) => t(`modeleEditeur.structure.blocks.${name}`, o);
  const { etat, modifier, modifiable, saisieActive, erreurs, finSaisie } = useEditeur();
  const canType = saisieActive ?? modifiable;
  const blocks = lireChemin(etat.courant, ['structure', 'blocks']) || [];
  const write = (list, options) => modifier(['structure', 'blocks'], list, k('title'), options);
  const change = (i, values, options) => write(blocks.map((b, j) => (j === i ? { ...b, ...values } : b)), options);

  return (
    <section className="fl-mod-groupe fl-mod-groupe-large" data-reusable-blocks>
      <span className="fl-mod-titre-groupe">{k('title')}</span>
      <span className="fl-mod-aide">{k('help')}</span>
      <ol className="fl-mod-liste">
        {blocks.map((block, i) => {
          const name = block.title || k('untitled');
          const error = Object.entries(erreurs).find(([path]) => path.startsWith(`structure.blocks[${i}]`) || path.startsWith(`structure.blocks.${i}`));
          return (
            <li key={block.id} className="fl-mod-block" data-block={block.id}>
              <label className="fl-mod-champ">
                <span className="fl-mod-libelle">{k('block_title')}</span>
                <input className="fl-mod-saisie" value={block.title} maxLength={TITLE_MAX} readOnly={!canType} onBlur={finSaisie} onChange={(e) => change(i, { title: stripForbidden(e.target.value) }, { typing: true })} />
              </label>
              <label className="fl-mod-champ">
                <span className="fl-mod-libelle">{k('block_text')}</span>
                <textarea className="fl-mod-zone" value={block.text} maxLength={5000} readOnly={!canType} onBlur={finSaisie} onChange={(e) => change(i, { text: e.target.value }, { typing: true })} />
              </label>
              <div className="fl-callout-options" role="radiogroup" aria-label={k('tone_of', { block: name })}>
                {TONES.map((tone) => (
                  <label key={tone} className="fl-callout-tone" data-tone={tone}>
                    <input type="radio" name={`tone-${block.id}`} value={tone} checked={block.tone === tone} disabled={!modifiable} onChange={() => change(i, { tone })} />
                    <span className="fl-callout-swatch" aria-hidden="true" />
                    {t(`casedetail.redaction.callout.tone_${tone}`)}
                  </label>
                ))}
              </div>
              {error && <span className="fl-mod-erreur" role="alert">{error[1]}</span>}
              {modifiable && (
                <div className="fl-mod-segment">
                  <button type="button" className="fl-mod-option" disabled={i === 0} aria-label={`${k('up')} : ${name}`} onClick={() => write(swap(blocks, i, -1))}>{k('up')}</button>
                  <button type="button" className="fl-mod-option" disabled={i === blocks.length - 1} aria-label={`${k('down')} : ${name}`} onClick={() => write(swap(blocks, i, 1))}>{k('down')}</button>
                  <button type="button" className="fl-mod-option" aria-label={`${k('remove')} : ${name}`} onClick={() => write(blocks.filter((_, j) => j !== i))}>{k('remove')}</button>
                </div>
              )}
            </li>
          );
        })}
      </ol>
      {modifiable && (
        <button type="button" className="fl-mod-action" data-add-block disabled={blocks.length >= BLOCKS_MAX} onClick={() => write([...blocks, { id: newId(blocks), title: '', tone: TONES[0], text: '' }])}>{k('add')}</button>
      )}
    </section>
  );
}
