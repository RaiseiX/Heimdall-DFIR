import { useState, useEffect, useRef, useMemo, useId } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertTriangle, RefreshCw, X } from 'lucide-react';
import { casesAPI } from '../../utils/api';
import Alert from '../ui/Alert';
import Button from '../ui/Button';

const CLES_ERREUR = {
  409: 'caseAiSettings.error_conflict',
  400: 'caseAiSettings.error_invalid_provider',
  403: 'caseAiSettings.error_forbidden',
};

const CHAMPS_BOOLEENS = ['confidential', 'ai_external_allowed'];
const FOCALISABLES = 'button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])';

const dialogStyle = { margin: 16, outline: 'none' };
const closeStyle = { marginLeft: 'auto', color: 'var(--fl-dim)' };
const titleStyle = { color: 'var(--fl-text)' };
const fieldGroupStyle = { marginBottom: 14 };
const alertStyle = { marginBottom: 14 };
const hintStyle = { margin: '4px 0 0', color: 'var(--fl-muted)', fontSize: 'var(--fs-md)' };
const statusStyle = { margin: 0, color: 'var(--fl-muted)', fontSize: 'var(--fs-lg)' };
const checkStyle = { display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14, color: 'var(--fl-text)', fontSize: 'var(--fs-lg)' };
const accentStyle = { accentColor: 'var(--fl-accent)' };
const confirmStyle = { margin: 16, maxWidth: 420, outline: 'none' };
const confirmRowStyle = { display: 'flex', alignItems: 'flex-start', gap: 8 };
const warnIconStyle = { color: 'var(--fl-warn)', flexShrink: 0, marginTop: 2 };
const confirmTextStyle = { margin: 0, color: 'var(--fl-text)', fontSize: 'var(--fs-lg)', lineHeight: 1.5 };

function normaliser(donnees) {
  return {
    confidential: !!donnees?.confidential,
    ai_external_allowed: !!donnees?.ai_external_allowed,
    ai_provider_id: donnees?.ai_provider_id || '',
  };
}

export default function CaseAiSettingsModal({ caseId, open, onClose }) {
  const { t } = useTranslation();
  const uid = useId();
  const titleId = `${uid}-title`;
  const selectId = `${uid}-provider`;
  const blockedId = `${uid}-blocked`;
  const confirmTextId = `${uid}-confirm`;
  const dialogRef = useRef(null);
  const confirmRef = useRef(null);
  const cancelRef = useRef(null);

  const [phase, setPhase] = useState('loading');
  const [attempt, setAttempt] = useState(0);
  const [server, setServer] = useState(null);
  const [draft, setDraft] = useState(null);
  const [providers, setProviders] = useState([]);
  const [confirmation, setConfirmation] = useState(null);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!open) return undefined;
    let active = true;
    setPhase('loading');
    setError('');
    setSaved(false);
    setConfirmation(null);
    casesAPI.aiSettings(caseId)
      .then(({ data }) => {
        if (!active) return;
        const state = normaliser(data);
        setServer(state);
        setDraft(state);
        setProviders(Array.isArray(data?.providers) ? data.providers : []);
        setPhase('ready');
      })
      .catch(() => {
        if (active) setPhase('error');
      });
    return () => { active = false; };
  }, [open, caseId, attempt]);

  useEffect(() => {
    if (!open) return undefined;
    const previous = document.activeElement;
    dialogRef.current?.focus();
    return () => {
      if (previous && typeof previous.focus === 'function') previous.focus();
    };
  }, [open]);

  useEffect(() => {
    if (!confirmation) return undefined;
    const trigger = document.activeElement;
    cancelRef.current?.focus();
    return () => {
      if (trigger?.isConnected && typeof trigger.focus === 'function') trigger.focus();
    };
  }, [confirmation]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => {
      if (e.key !== 'Escape') return;
      if (confirmation) setConfirmation(null);
      else onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open, confirmation, onClose]);

  const changes = useMemo(() => {
    if (!server || !draft) return {};
    const body = {};
    for (const champ of CHAMPS_BOOLEENS) {
      if (draft[champ] !== server[champ]) body[champ] = draft[champ];
    }
    if (draft.ai_provider_id !== server.ai_provider_id) body.ai_provider_id = draft.ai_provider_id || null;
    return body;
  }, [server, draft]);

  if (!open) return null;

  const dirty = Object.keys(changes).length > 0;
  const externalBlocked = !!draft && (draft.confidential || !draft.ai_external_allowed);
  const isExternal = (id) => providers.some((p) => p.id === id && p.class === 'external');

  function touch() {
    setSaved(false);
    setError('');
  }

  function toggleConfidential(checked) {
    touch();
    setDraft((d) => ({
      ...d,
      confidential: checked,
      ai_provider_id: checked && isExternal(d.ai_provider_id) ? '' : d.ai_provider_id,
    }));
  }

  function toggleExternal(checked) {
    if (checked) {
      setConfirmation({ type: 'external' });
      return;
    }
    touch();
    setDraft((d) => ({
      ...d,
      ai_external_allowed: false,
      ai_provider_id: isExternal(d.ai_provider_id) ? '' : d.ai_provider_id,
    }));
  }

  function chooseProvider(id) {
    if (id && isExternal(id)) {
      setConfirmation({ type: 'provider', id });
      return;
    }
    touch();
    setDraft((d) => ({ ...d, ai_provider_id: id }));
  }

  function accept() {
    touch();
    if (confirmation.type === 'external') setDraft((d) => ({ ...d, ai_external_allowed: true }));
    else setDraft((d) => ({ ...d, ai_provider_id: confirmation.id }));
    setConfirmation(null);
  }

  async function save() {
    if (!dirty || saving) return;
    setSaving(true);
    touch();
    try {
      const { data } = await casesAPI.updateAiSettings(caseId, changes);
      const state = data && typeof data === 'object' ? normaliser(data) : draft;
      setServer(state);
      setDraft(state);
      setSaved(true);
    } catch (err) {
      setError(t(CLES_ERREUR[err?.response?.status] || 'caseAiSettings.error_generic'));
    } finally {
      setSaving(false);
    }
  }

  function trapTab(e) {
    if (e.key !== 'Tab') return;
    const root = confirmation ? confirmRef.current : dialogRef.current;
    if (!root) return;
    const targets = Array.from(root.querySelectorAll(FOCALISABLES)).filter((el) => !el.disabled);
    if (targets.length === 0) {
      e.preventDefault();
      root.focus();
      return;
    }
    const first = targets[0];
    const last = targets[targets.length - 1];
    const current = document.activeElement;
    if (e.shiftKey && (current === first || current === root)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && current === last) {
      e.preventDefault();
      first.focus();
    }
  }

  const confirmedProvider = confirmation?.type === 'provider' ? providers.find((p) => p.id === confirmation.id) : null;

  return (
    <div onKeyDown={trapTab}>
      <div className="fl-modal-overlay" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
        <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} className="fl-modal" style={dialogStyle}>
          <div className="fl-modal-header">
            <span id={titleId} style={titleStyle}>{t('caseAiSettings.title')}</span>
            <Button variant="ghost" size="xs" icon={X} ariaLabel={t('caseAiSettings.close')} title={t('caseAiSettings.close')} onClick={onClose} style={closeStyle} />
          </div>

          <div className="fl-modal-body">
            {phase === 'loading' && <p role="status" style={statusStyle}>{t('caseAiSettings.loading')}</p>}

            {phase === 'error' && (
              <div>
                <Alert variant="danger" message={t('caseAiSettings.load_error')} style={alertStyle} />
                <Button variant="secondary" size="sm" icon={RefreshCw} onClick={() => setAttempt((n) => n + 1)}>{t('caseAiSettings.retry')}</Button>
              </div>
            )}

            {phase === 'ready' && draft && (
              <>
                {error && <Alert variant="danger" message={error} style={alertStyle} />}
                {saved && <Alert variant="ok" message={t('caseAiSettings.saved')} style={alertStyle} />}

                <label style={checkStyle}>
                  <input type="checkbox" checked={draft.confidential} onChange={(e) => toggleConfidential(e.target.checked)} style={accentStyle} />
                  <span>{t('caseAiSettings.confidential_label')}</span>
                </label>

                <label style={checkStyle}>
                  <input
                    type="checkbox"
                    checked={draft.ai_external_allowed}
                    disabled={draft.confidential}
                    aria-describedby={externalBlocked ? blockedId : undefined}
                    onChange={(e) => toggleExternal(e.target.checked)}
                    style={accentStyle}
                  />
                  <span>{t('caseAiSettings.external_allowed_label')}</span>
                </label>

                <div style={fieldGroupStyle}>
                  <label className="fl-label" htmlFor={selectId}>{t('caseAiSettings.provider_label')}</label>
                  <select
                    id={selectId}
                    className="fl-select"
                    value={draft.ai_provider_id}
                    aria-describedby={externalBlocked ? blockedId : undefined}
                    onChange={(e) => chooseProvider(e.target.value)}
                  >
                    <option value="">{t('caseAiSettings.provider_local')}</option>
                    {providers.map((p) => {
                      const external = p.class === 'external';
                      return (
                        <option key={p.id} value={p.id} disabled={external && externalBlocked}>
                          {external ? `${p.name} (${t('caseAiSettings.class_external')})` : p.name}
                        </option>
                      );
                    })}
                  </select>
                  {providers.length === 0 && <p style={hintStyle}>{t('caseAiSettings.no_provider_hint')}</p>}
                  {externalBlocked && <p id={blockedId} style={hintStyle}>{t('caseAiSettings.external_blocked')}</p>}
                </div>
              </>
            )}
          </div>

          <div className="fl-modal-footer">
            <Button variant="ghost" onClick={onClose}>{t('caseAiSettings.cancel')}</Button>
            {phase === 'ready' && (
              <Button variant="primary" onClick={save} disabled={!dirty} loading={saving}>
                {saving ? t('caseAiSettings.saving') : t('caseAiSettings.save')}
              </Button>
            )}
          </div>
        </div>
      </div>

      {confirmation && (
        <div className="fl-modal-overlay" onClick={(e) => { if (e.target === e.currentTarget) setConfirmation(null); }}>
          <div
            ref={confirmRef}
            role="alertdialog"
            aria-modal="true"
            aria-label={t('caseAiSettings.title')}
            aria-describedby={confirmTextId}
            tabIndex={-1}
            className="fl-modal"
            style={confirmStyle}
          >
            <div className="fl-modal-body">
              <div style={confirmRowStyle}>
                <AlertTriangle size={14} style={warnIconStyle} />
                <p id={confirmTextId} style={confirmTextStyle}>
                  {confirmation.type === 'provider'
                    ? t('caseAiSettings.confirm_provider', { name: confirmedProvider?.name || '' })
                    : t('caseAiSettings.confirm_external_allowed')}
                </p>
              </div>
            </div>
            <div className="fl-modal-footer">
              <button ref={cancelRef} type="button" className="fl-btn fl-btn-ghost" onClick={() => setConfirmation(null)}>{t('caseAiSettings.confirm_cancel')}</button>
              <Button variant="primary" onClick={accept}>{t('caseAiSettings.confirm_accept')}</Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
