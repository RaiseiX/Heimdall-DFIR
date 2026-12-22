import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AUDIENCES, TLP_LEVELS, TLP_LABELS, covers, serializeAudiences } from '../collab/restriction.js';
import './restriction.css';

export default function RestrictionDialog({
  anchor = null, title, withTlp = false, initial = {}, noneSelected = false, existing = false, reportTlp = null, onApply, onLift = null, onCancel,
}) {
  const { t } = useTranslation();
  const k = (key) => t(`casedetail.redaction.restriction.${key}`);
  const id = useId();
  const ref = useRef(null);
  const [audiences, setAudiences] = useState(() => (noneSelected ? [] : AUDIENCES.filter((a) => (initial.audiences || AUDIENCES.join('+')).split('+').includes(a))));
  const [tlp, setTlp] = useState(initial.tlp || '');

  const next = { audiences: serializeAudiences(audiences), tlp: tlp || null };
  const tlpRestricts = next.tlp && (!reportTlp || TLP_LEVELS.indexOf(next.tlp) > TLP_LEVELS.indexOf(reportTlp));
  let refusal = '';
  if (audiences.length === 0) refusal = k('notice.no_audience');
  else if (withTlp && !next.audiences && !tlpRestricts) refusal = k('notice.no_effect');
  const widens = existing && !refusal && (noneSelected || !covers(next, initial));

  useEffect(() => {
    const first = ref.current && ref.current.querySelector('input');
    if (first) first.focus();
  }, []);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !anchor || !anchor.getBoundingClientRect) return;
    const r = anchor.getBoundingClientRect();
    el.style.top = `${Math.max(8, Math.min(r.bottom + 8, window.innerHeight - el.offsetHeight - 8))}px`;
    el.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - el.offsetWidth - 8))}px`;
  }, [anchor]);

  useEffect(() => {
    const outside = (e) => {
      if (ref.current && ref.current.contains(e.target)) return;
      if (anchor && anchor.contains && anchor.contains(e.target)) return;
      onCancel(false);
    };
    document.addEventListener('mousedown', outside);
    return () => document.removeEventListener('mousedown', outside);
  }, [anchor, onCancel]);

  const toggle = (audience) => setAudiences((list) => (list.includes(audience) ? list.filter((a) => a !== audience) : [...list, audience]));
  const apply = () => { if (!refusal) onApply({ audiences, tlp: next.tlp }); };

  const onKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onCancel(true);
    } else if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
      e.preventDefault();
      apply();
    }
  };

  return (
    <div className="fl-redac-dialogue" role="dialog" aria-labelledby={`${id}-title`} data-restriction-dialog ref={ref} onKeyDown={onKeyDown}>
      <p className="fl-redac-dialogue-titre" id={`${id}-title`}>{title}</p>
      <fieldset className="fl-restriction-audiences">
        <legend className="fl-redac-dialogue-champ">{k('audiences_legend')}</legend>
        {AUDIENCES.map((a) => (
          <label key={a} className="fl-restriction-audience">
            <input type="checkbox" value={a} checked={audiences.includes(a)} onChange={() => toggle(a)} />
            <span>{k(`audience_${a}`)}</span>
          </label>
        ))}
      </fieldset>
      {withTlp && (
        <label className="fl-restriction-tlp">
          <span className="fl-redac-dialogue-champ">{k('tlp_field')}</span>
          <select className="fl-redac-dialogue-input" value={tlp} onChange={(e) => setTlp(e.target.value)}>
            <option value="">{k('tlp_report')}</option>
            {TLP_LEVELS.map((level) => <option key={level} value={level}>{TLP_LABELS[level]}</option>)}
          </select>
        </label>
      )}
      <p className="fl-redac-dialogue-aide" id={`${id}-reason`} role="status">{refusal || (widens ? k('widens') : '')}</p>
      <div className="fl-redac-dialogue-actions">
        {existing && onLift && <button type="button" className="fl-redac-action" data-restriction="lift" onClick={onLift}>{k('lift')}</button>}
        <button type="button" className="fl-redac-action" data-restriction="cancel" onClick={() => onCancel(true)}>{k('cancel')}</button>
        <button type="button" className="fl-redac-action fl-redac-action-primaire" data-restriction="apply" aria-disabled={refusal ? 'true' : 'false'} aria-describedby={`${id}-reason`} onClick={apply}>{k(existing ? 'apply_change' : 'apply')}</button>
      </div>
    </div>
  );
}
