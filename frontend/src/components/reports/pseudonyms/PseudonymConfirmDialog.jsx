import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import useDialogue from '../revue/useDialogue';
import '../exportTarget.css';

export default function PseudonymConfirmDialog({ request, changed = false, onCancel, onConfirm }) {
  const { t } = useTranslation();
  const k = (key, o) => t(`casedetail.report_pseudonyms.${key}`, o);
  const id = useId();
  const { racine, circuler } = useDialogue(onCancel);
  const [confirmed, setConfirmed] = useState(false);
  const { people, images, digest } = request;

  return (
    <div className="fl-modal-overlay">
      <div ref={racine} className="fl-modal fl-export-removal" role="dialog" aria-modal="true" aria-labelledby={`${id}-title`} data-pseudonym-confirm onKeyDown={circuler}>
        <h2 className="fl-modal-header fl-export-removal-title" id={`${id}-title`}>{k('confirm_title')}</h2>
        <div className="fl-modal-body">
          {changed && <p className="fl-export-target-warning" role="status">{k('confirm_changed')}</p>}
          <p>{k('confirm_people', { count: people })}</p>
          {images > 0 && <p className="fl-export-target-warning">{k('confirm_images', { count: images })}</p>}
          <p className="fl-export-target-note">{k('limits')}</p>
          <label className="fl-export-removal-confirm">
            <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
            <span>{k(images > 0 ? 'confirm_box_images' : 'confirm_box')}</span>
          </label>
        </div>
        <div className="fl-modal-footer fl-export-removal-actions">
          <button type="button" className="fl-redac-action" onClick={onCancel}>{k('cancel')}</button>
          <button type="button" className="fl-redac-action fl-redac-action-primaire" disabled={!confirmed} onClick={() => onConfirm({ digest, images })}>{k('confirm_export')}</button>
        </div>
      </div>
    </div>
  );
}
