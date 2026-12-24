import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { MARGIN_SIDES, clampMargin, marginRange } from './pageMargins';
import './page.css';

const RULER_SPACE_PX = 40;
const PX_PER_MM = 96 / 25.4;
const KEYBOARD_COMMIT_MS = 1000;
const LABEL_CLEARANCE_MM = 4;
const DRAG_THRESHOLD_MM = 1;
const GROW_KEY = { left: 'ArrowRight', right: 'ArrowLeft', top: 'ArrowDown', bottom: 'ArrowUp' };
const SHRINK_KEY = { left: 'ArrowLeft', right: 'ArrowRight', top: 'ArrowUp', bottom: 'ArrowDown' };
const HORIZONTAL = ['left', 'right'];
const VERTICAL = ['top', 'bottom'];

function Ruler({ sides, length, margins, children }) {
  const [start, end] = sides;
  const handles = [margins[start], length - margins[end]];
  const count = Math.ceil(length / 10) - 1;
  return (
    <div className={`fl-ruler fl-ruler-${start === 'left' ? 'top' : 'side'}`} data-ruler={start === 'left' ? 'top' : 'side'}>
      <span className={`fl-ruler-margin fl-ruler-margin-${start}`} aria-hidden="true" />
      <span className={`fl-ruler-margin fl-ruler-margin-${end}`} aria-hidden="true" />
      <span className="fl-ruler-scale" aria-hidden="true">
        {Array.from({ length: count }, (_, i) => i + 1).map((cm) => (
          <span key={cm} className="fl-ruler-cm">
            {handles.every((mm) => Math.abs(mm - cm * 10) >= LABEL_CLEARANCE_MM) && <span>{cm}</span>}
          </span>
        ))}
      </span>
      {children}
    </div>
  );
}

export default function PageSheet({ layout, margins, editable, rulers, onChange, onPaper, toolbarRef, children }) {
  const { t, i18n } = useTranslation();
  const sheetRef = useRef(null);
  const [paper, setPaper] = useState(false);
  const [draft, setDraft] = useState(null);
  const draftRef = useRef(null);
  const timer = useRef(null);
  const drag = useRef(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const shown = margins && draft ? { ...margins, [draft.side]: draft.value } : margins;

  const updateDraft = useCallback((next) => {
    draftRef.current = next;
    setDraft(next);
  }, []);

  const commit = useCallback(() => {
    clearTimeout(timer.current);
    const pending = draftRef.current;
    updateDraft(null);
    if (pending) onChangeRef.current(pending.side, pending.value);
  }, [updateDraft]);

  useEffect(() => () => {
    clearTimeout(timer.current);
    if (draftRef.current) onChangeRef.current(draftRef.current.side, draftRef.current.value);
  }, []);

  const withRulers = paper && rulers && Boolean(shown);
  useEffect(() => {
    if (editable && withRulers) return;
    clearTimeout(timer.current);
    drag.current = null;
    updateDraft(null);
  }, [editable, withRulers, updateDraft]);

  const width = layout ? layout.width_mm : 0;
  useLayoutEffect(() => {
    const sheet = sheetRef.current;
    const column = sheet && sheet.parentElement;
    if (!column || !width) {
      setPaper(false);
      return undefined;
    }
    const measure = () => {
      setPaper(sheet.clientWidth >= width * PX_PER_MM + RULER_SPACE_PX);
      const toolbar = toolbarRef && toolbarRef.current;
      if (toolbar) sheet.style.setProperty('--toolbar-height', `${toolbar.offsetHeight + (parseFloat(getComputedStyle(toolbar).top) || 0)}px`);
    };
    measure();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver(measure);
    observer.observe(column);
    if (toolbarRef && toolbarRef.current) observer.observe(toolbarRef.current);
    return () => observer.disconnect();
  }, [width, toolbarRef]);

  useEffect(() => { if (onPaper) onPaper(paper); }, [paper, onPaper]);

  useLayoutEffect(() => {
    const sheet = sheetRef.current;
    if (!sheet || !layout || !shown) return;
    sheet.style.setProperty('--page-width', `${layout.width_mm}mm`);
    sheet.style.setProperty('--page-height', `${layout.height_mm}mm`);
    MARGIN_SIDES.forEach((side) => sheet.style.setProperty(`--page-${side}`, `${shown[side]}mm`));
  });

  const move = (side, value) => updateDraft({ side, value: clampMargin(layout, margins, side, value) });

  const handleProps = (side) => {
    const horizontal = HORIZONTAL.includes(side);
    const { min, max } = marginRange(layout, margins, side);
    const value = shown[side];
    const text = t('casedetail.redaction.page.value', { value: value.toLocaleString(i18n.language) });
    return {
      text,
      attributes: {
        className: `fl-ruler-handle fl-ruler-handle-${side}`,
        role: 'slider',
        tabIndex: 0,
        'data-margin': side,
        'aria-label': t(`casedetail.redaction.page.margin_${side}`),
        'aria-orientation': horizontal ? 'horizontal' : 'vertical',
        'aria-valuemin': Math.min(min, value),
        'aria-valuemax': Math.max(max, value),
        'aria-valuenow': value,
        'aria-valuetext': text,
        'aria-disabled': editable ? 'false' : 'true',
        onPointerDown: (e) => {
          if (!editable || e.button !== 0) return;
          if (draftRef.current) commit();
          e.currentTarget.setPointerCapture(e.pointerId);
          const rect = sheetRef.current.querySelector('[data-page-guides]').getBoundingClientRect();
          drag.current = { side, origin: horizontal ? e.clientX : e.clientY, from: value, scale: rect.width / layout.width_mm };
        },
        onPointerMove: (e) => {
          const current = drag.current;
          if (!current || current.side !== side) return;
          const distance = ((horizontal ? e.clientX : e.clientY) - current.origin) / current.scale;
          if (Math.abs(distance) < DRAG_THRESHOLD_MM && !draftRef.current) return;
          move(side, current.from + (side === 'left' || side === 'top' ? distance : -distance));
        },
        onPointerUp: () => {
          if (!drag.current) return;
          drag.current = null;
          commit();
        },
        onPointerCancel: () => {
          drag.current = null;
          updateDraft(null);
        },
        onKeyDown: (e) => {
          if (!editable) return;
          if (e.key === 'Escape' && draftRef.current) {
            e.preventDefault();
            e.stopPropagation();
            clearTimeout(timer.current);
            drag.current = null;
            updateDraft(null);
            return;
          }
          const step = e.shiftKey ? 5 : 1;
          const targets = { [GROW_KEY[side]]: value + step, [SHRINK_KEY[side]]: value - step, Home: min, End: max };
          if (targets[e.key] === undefined) return;
          e.preventDefault();
          move(side, targets[e.key]);
          clearTimeout(timer.current);
          timer.current = setTimeout(commit, KEYBOARD_COMMIT_MS);
        },
        onBlur: () => { if (draftRef.current) commit(); },
      },
    };
  };

  const renderHandle = (side) => {
    const { text, attributes } = handleProps(side);
    return (
      <span key={side} {...attributes}>
        {draft && draft.side === side && <span className="fl-ruler-value" aria-hidden="true">{`${t(`casedetail.redaction.page.side_${side}`)} : ${text}`}</span>}
      </span>
    );
  };

  return (
    <div className="fl-page-sheet" ref={sheetRef} data-paper={paper ? '' : undefined} data-rulers={withRulers ? '' : undefined}>
      {withRulers && <Ruler sides={HORIZONTAL} length={layout.width_mm} margins={shown}>{HORIZONTAL.map(renderHandle)}</Ruler>}
      {withRulers && <Ruler sides={VERTICAL} length={layout.height_mm} margins={shown}>{VERTICAL.map(renderHandle)}</Ruler>}
      {children}
      {withRulers && (
        <div className="fl-page-guides" data-page-guides aria-hidden="true">
          {draft && <span className={`fl-page-guide fl-page-guide-${draft.side}`} />}
        </div>
      )}
    </div>
  );
}
