import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { clampMargin, marginRange } from './pageMargins';
import './page.css';

const FIELDS = ['top', 'bottom', 'left', 'right'];

function MarginField({ side, value, label, describedBy, disabled, onCommit }) {
  const id = useId();
  const [text, setText] = useState(String(value));
  useEffect(() => { setText(String(value)); }, [value]);
  const commit = () => {
    if (text.trim() === String(value)) return;
    setText(String(onCommit(side, text)));
  };
  return (
    <div className="fl-margins-row">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        className="fl-redac-dialogue-input"
        type="number"
        step="any"
        data-margin-field={side}
        value={text}
        disabled={disabled}
        aria-describedby={describedBy}
        onChange={(e) => setText(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key !== 'Enter') return;
          e.preventDefault();
          commit();
        }}
      />
    </div>
  );
}

export default function MarginsDialog({
  anchor = null, layout, margins, customized, templateName, editable, reviewer = false, paper, rulers, onChange, onReset, onRulers, onClose,
}) {
  const { t, i18n } = useTranslation();
  const k = (key, options) => t(`casedetail.redaction.page.${key}`, options);
  const id = useId();
  const ref = useRef(null);
  const [adjusted, setAdjusted] = useState(null);

  useEffect(() => {
    const first = ref.current && ref.current.querySelector('input:not(:disabled)');
    if (first) first.focus();
  }, []);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !anchor || !anchor.getBoundingClientRect) return;
    const rect = anchor.getBoundingClientRect();
    el.style.top = `${Math.max(8, Math.min(rect.bottom + 8, window.innerHeight - el.offsetHeight - 8))}px`;
    el.style.left = `${Math.max(8, Math.min(rect.left, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [anchor]);

  useEffect(() => {
    const outside = (e) => {
      if (ref.current && ref.current.contains(e.target)) return;
      if (e.target.closest && e.target.closest('[data-ruler]')) return;
      // Unmounting a focused field does not trigger its blur handler.
      if (ref.current && ref.current.contains(document.activeElement)) document.activeElement.blur();
      onClose(false);
    };
    document.addEventListener('mousedown', outside);
    return () => document.removeEventListener('mousedown', outside);
  }, [onClose]);

  const change = (side, text) => {
    const wanted = Number(text.replace(',', '.'));
    if (text.trim() === '' || !Number.isFinite(wanted)) return margins[side];
    const value = clampMargin(layout, margins, side, wanted);
    setAdjusted(value === wanted ? null : { side, value, ...marginRange(layout, margins, side) });
    onChange(side, value);
    return value;
  };

  const format = (value) => k('value', { value: value.toLocaleString(i18n.language) });
  let status = customized ? k('customized', { name: templateName }) : k('from_template', { name: templateName });
  if (reviewer) status = k('reviewer');
  else if (!editable) status = k('unavailable');
  else if (adjusted !== null) status = k('adjusted', { side: k(`side_${adjusted.side}`), value: adjusted.value, min: adjusted.min, max: adjusted.max });

  return (
    <div
      className="fl-redac-dialogue fl-margins-dialog"
      role="dialog"
      aria-labelledby={`${id}-title`}
      data-margins-dialog
      ref={ref}
      onKeyDown={(e) => {
        if (e.key !== 'Escape') return;
        e.preventDefault();
        e.stopPropagation();
        onClose(true);
      }}
    >
      <p className="fl-redac-dialogue-titre" id={`${id}-title`}>{k('title')}</p>
      {FIELDS.map((side) => (
        <MarginField key={side} side={side} value={margins[side]} label={k('field', { side: k(`side_${side}`) })} describedBy={`${id}-status`} disabled={!editable} onCommit={change} />
      ))}
      <div className="fl-margins-row">
        <span>{k('writing_width')}</span>
        <span className="fl-margins-width" data-writing-width>{format(Math.round((layout.width_mm - margins.left - margins.right) * 10) / 10)}</span>
      </div>
      <label className="fl-margins-row">
        <span>{k('show_rulers')}</span>
        <input type="checkbox" checked={rulers} onChange={(e) => onRulers(e.target.checked)} />
      </label>
      {rulers && !paper && <p className="fl-redac-dialogue-aide" data-rulers-hidden>{k('too_narrow')}</p>}
      <p className="fl-redac-dialogue-aide" id={`${id}-status`} role="status">{status}</p>
      <p className="fl-redac-dialogue-aide">{k('scope')}</p>
      <div className="fl-redac-dialogue-actions">
        <button
          type="button"
          className="fl-redac-action"
          data-margins-reset
          aria-disabled={editable && customized ? 'false' : 'true'}
          onClick={() => {
            if (!editable || !customized) return;
            setAdjusted(null);
            onReset();
          }}
        >
          {k('reset')}
        </button>
        <button type="button" className="fl-redac-action fl-redac-action-primaire" onClick={() => onClose(true)}>{k('close')}</button>
      </div>
    </div>
  );
}
