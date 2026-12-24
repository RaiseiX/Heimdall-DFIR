import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { TITLE_MAX } from './customSections';

export function SectionTitleField({ title, custom }) {
  const { t } = useTranslation();
  const stored = custom.title;
  const [value, setValue] = useState(stored);
  const field = useRef(null);
  const typed = useRef(false);

  useEffect(() => { if (!typed.current) setValue(stored); }, [stored]);

  useEffect(() => {
    if (!custom.focusTitle || !field.current) return;
    field.current.focus();
    field.current.scrollIntoView({ block: 'center' });
  }, [custom.focusTitle]);

  const save = () => {
    if (typed.current && value !== stored) custom.onRename(value);
    typed.current = false;
  };

  return (
    <input
      ref={field}
      type="text"
      className="fl-section-title-field"
      data-section-title
      value={value}
      maxLength={TITLE_MAX}
      readOnly={!custom.editable}
      placeholder={t('casedetail.redaction.sections.title')}
      aria-label={t('casedetail.redaction.sections.title_of', { section: title })}
      onChange={(e) => { typed.current = true; setValue(e.target.value); }}
      onBlur={save}
      onKeyDown={(e) => {
        if (e.key === 'Enter') e.currentTarget.blur();
        if (e.key === 'Escape') { e.stopPropagation(); typed.current = false; setValue(stored); }
      }}
    />
  );
}

export default function CustomSectionControls({ custom, title }) {
  const { t } = useTranslation();
  const k = (name, o) => t(`casedetail.redaction.sections.${name}`, o);
  const [confirming, setConfirming] = useState(false);
  const kept = useRef(false);
  const button = (name, onClick, disabled = false, autoFocus = false) => (
    <button key={name} type="button" autoFocus={autoFocus} className="fl-redac-action" data-section-action={name} disabled={disabled} aria-label={`${k(name)} : ${title}`} onClick={onClick}>{k(name)}</button>
  );
  if (confirming) {
    return (
      <span className="fl-section-controls" role="group" aria-label={k('confirm_question', { section: title })}>
        <span>{k('confirm_short')}</span>
        {button('confirm_remove', custom.onRemove)}
        {button('keep', () => { kept.current = true; setConfirming(false); }, false, true)}
      </span>
    );
  }
  return (
    <span className="fl-section-controls">
      {button('up', () => custom.onMove(-1), custom.first)}
      {button('down', () => custom.onMove(1), custom.last)}
      {button('remove', () => setConfirming(true), false, kept.current)}
    </span>
  );
}
