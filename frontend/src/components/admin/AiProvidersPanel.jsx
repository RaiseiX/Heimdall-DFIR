import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { Plus, RefreshCw, Pencil, Trash2, Bot } from 'lucide-react';
import { adminAPI } from '../../utils/api';
import { Button, Modal, Alert, Spinner, EmptyState, Badge } from '../ui';

const KINDS = ['ollama', 'openai-compat', 'anthropic', 'gemini'];

const EMPTY_FORM = {
  kind: 'ollama',
  name: '',
  base_url: '',
  default_model: '',
  enabled: true,
  secret: '',
  clear_secret: false,
};

const kindKey = (kind) => `admin.aiProviders.kind_${String(kind).replace(/-/g, '_')}`;

function errorMessage(err, t, fallbackKey) {
  const status = err?.response?.status;
  const data = err?.response?.data;
  if (data?.code === 'SECRETS_KEY_MISSING') return t('admin.aiProviders.error_secrets_key_missing');
  if (status === 409) return t('admin.aiProviders.error_name_taken');
  const detail = typeof data?.error === 'string' ? data.error : '';
  return detail ? `${t(fallbackKey)} ${detail}` : t(fallbackKey);
}

const listStyle = { border: '1px solid var(--fl-border)', borderRadius: 8, background: 'var(--fl-panel)', listStyle: 'none', margin: 0, padding: 0 };
const rowStyle = { display: 'flex', alignItems: 'center', gap: 16, padding: '12px 16px' };
const metaStyle = { display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8, marginTop: 4, color: 'var(--fl-muted)', fontSize: 'var(--fs-md)' };
const monoStyle = { fontFamily: 'var(--f-mono, "JetBrains Mono", monospace)' };
const fieldGroupStyle = { marginBottom: 14 };
const hintStyle = { margin: '4px 0 0', color: 'var(--fl-muted)', fontSize: 'var(--fs-md)' };
const checkStyle = { display: 'flex', alignItems: 'center', gap: 8, color: 'var(--fl-text)', fontSize: 'var(--fs-lg)' };

export default function AiProvidersPanel() {
  const { t } = useTranslation();
  const [providers, setProviders] = useState([]);
  const [secretsOk, setSecretsOk] = useState(true);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [form, setForm] = useState(null);
  const [formError, setFormError] = useState('');
  const [saving, setSaving] = useState(false);
  const [toDelete, setToDelete] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [busyId, setBusyId] = useState(null);
  const nameRef = useRef(null);
  const returnFocus = useRef(null);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError('');
    try {
      const [cfg, list] = await Promise.all([adminAPI.aiConfig(), adminAPI.aiProviders()]);
      setSecretsOk(cfg?.data?.secrets_key_configured !== false);
      setProviders(Array.isArray(list?.data?.providers) ? list.data.providers : []);
    } catch (err) {
      setLoadError(errorMessage(err, t, 'admin.aiProviders.load_error'));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => { load(); }, [load]);

  const formOpen = form !== null;
  useEffect(() => {
    if (formOpen) nameRef.current?.focus();
  }, [formOpen]);

  function openForm(provider) {
    returnFocus.current = document.activeElement;
    setFormError('');
    setForm(provider
      ? { id: provider.id, kind: provider.kind, name: provider.name, base_url: provider.base_url, default_model: provider.default_model || '', enabled: !!provider.enabled, secret: '', clear_secret: false, hadKey: !!provider.has_key, original_model: provider.default_model || '', cls: provider.class }
      : { ...EMPTY_FORM });
  }

  const closeForm = useCallback(() => {
    setForm(null);
    setFormError('');
    const target = returnFocus.current;
    returnFocus.current = null;
    if (target && typeof target.focus === 'function') setTimeout(() => target.focus(), 0);
  }, []);

  function setField(name, value) {
    setForm((f) => ({ ...f, [name]: value }));
  }

  async function submit(e) {
    e.preventDefault();
    if (!form || saving) return;
    setSaving(true);
    setFormError('');
    const name = form.name.trim();
    const baseUrl = form.base_url.trim();
    const model = form.default_model.trim();
    try {
      if (form.id) {
        const body = { name, base_url: baseUrl, enabled: form.enabled };
        if (model !== form.original_model) body.default_model = model;
        if (form.secret) body.secret = form.secret;
        else if (form.clear_secret) body.clear_secret = true;
        await adminAPI.updateAiProvider(form.id, body);
      } else {
        const body = { kind: form.kind, name, base_url: baseUrl, enabled: form.enabled };
        if (model) body.default_model = model;
        if (form.secret) body.secret = form.secret;
        await adminAPI.createAiProvider(body);
      }
      setSaving(false);
      closeForm();
      await load();
    } catch (err) {
      setSaving(false);
      setForm((f) => (f ? { ...f, secret: '' } : f));
      setFormError(errorMessage(err, t, 'admin.aiProviders.save_error'));
    }
  }

  async function toggle(provider) {
    setBusyId(provider.id);
    setActionError('');
    try {
      await adminAPI.updateAiProvider(provider.id, { enabled: !provider.enabled });
      await load();
    } catch (err) {
      setActionError(errorMessage(err, t, 'admin.aiProviders.toggle_error'));
    } finally {
      setBusyId(null);
    }
  }

  async function confirmDelete() {
    if (!toDelete) return;
    setDeleting(true);
    setDeleteError('');
    try {
      await adminAPI.deleteAiProvider(toDelete.id);
      setToDelete(null);
      await load();
    } catch (err) {
      setDeleteError(errorMessage(err, t, 'admin.aiProviders.delete_error'));
    } finally {
      setDeleting(false);
    }
  }

  const isExternal = form
    ? (form.id ? form.cls === 'external' : form.kind === 'anthropic' || form.kind === 'gemini')
    : false;

  return (
    <section aria-labelledby="ai-providers-title" style={{ marginTop: 32 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 8 }}>
        <h3 id="ai-providers-title" className="font-semibold" style={{ color: 'var(--fl-text)', margin: 0 }}>{t('admin.aiProviders.title')}</h3>
        <div style={{ marginLeft: 'auto', display: 'flex', gap: 8 }}>
          <Button variant="ghost" size="sm" icon={RefreshCw} onClick={load} ariaLabel={t('admin.aiProviders.refresh')} title={t('admin.aiProviders.refresh')} />
          <Button variant="primary" size="sm" icon={Plus} onClick={() => openForm(null)}>{t('admin.aiProviders.add')}</Button>
        </div>
      </div>
      <p style={{ ...hintStyle, marginBottom: 14 }}>{t('admin.aiProviders.subtitle')}</p>

      {!secretsOk && <Alert variant="warn" message={t('admin.aiProviders.secrets_missing')} style={{ marginBottom: 14 }} />}
      {actionError && <Alert variant="danger" message={actionError} dismissible onDismiss={() => setActionError('')} style={{ marginBottom: 14 }} />}

      {loading && <Spinner full text={t('admin.aiProviders.loading')} />}

      {!loading && loadError && (
        <div>
          <Alert variant="danger" message={loadError} style={{ marginBottom: 10 }} />
          <Button variant="secondary" size="sm" icon={RefreshCw} onClick={load}>{t('admin.aiProviders.retry')}</Button>
        </div>
      )}

      {!loading && !loadError && providers.length === 0 && (
        <EmptyState
          icon={Bot}
          title={t('admin.aiProviders.empty_title')}
          subtitle={t('admin.aiProviders.empty_sub')}
        />
      )}

      {!loading && !loadError && providers.length > 0 && (
        <ul style={listStyle} aria-label={t('admin.aiProviders.list_label')}>
          {providers.map((p, i) => (
            <li key={p.id} style={{ ...rowStyle, borderTop: i === 0 ? 'none' : '1px solid var(--fl-border)' }}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span style={{ fontWeight: 600, color: 'var(--fl-text)' }}>{p.name}</span>
                  <Badge variant={p.class === 'external' ? 'warn' : 'dim'} mono={false}>
                    {t(p.class === 'external' ? 'admin.aiProviders.class_external' : 'admin.aiProviders.class_internal')}
                  </Badge>
                </div>
                <div style={metaStyle}>
                  <span>{t(kindKey(p.kind))}</span>
                  <span style={monoStyle}>{p.base_url}</span>
                  <span>{p.default_model || t('admin.aiProviders.no_model')}</span>
                  <span>{p.has_key ? t('admin.aiProviders.key_saved') : t('admin.aiProviders.key_none')}</span>
                </div>
              </div>
              <label style={checkStyle}>
                <input
                  type="checkbox"
                  role="switch"
                  checked={!!p.enabled}
                  disabled={busyId === p.id}
                  aria-label={t('admin.aiProviders.toggle_label', { name: p.name })}
                  onChange={() => toggle(p)}
                  style={{ accentColor: 'var(--fl-accent)' }}
                />
                <span>{p.enabled ? t('admin.aiProviders.enabled') : t('admin.aiProviders.disabled')}</span>
              </label>
              <Button variant="ghost" size="sm" icon={Pencil} ariaLabel={`${t('admin.aiProviders.edit')} ${p.name}`} title={t('admin.aiProviders.edit')} onClick={() => openForm(p)} />
              <Button variant="ghost" size="sm" icon={Trash2} ariaLabel={`${t('admin.aiProviders.delete')} ${p.name}`} title={t('admin.aiProviders.delete')} onClick={() => { setDeleteError(''); setToDelete(p); }} />
            </li>
          ))}
        </ul>
      )}

      <Modal
        open={!!form}
        size="md"
        title={form?.id ? t('admin.aiProviders.edit_title', { name: form.name }) : t('admin.aiProviders.add_title')}
        onClose={closeForm}
      >
        {form && (
          <form onSubmit={submit} autoComplete="off">
            <Modal.Body>
              {formError && <Alert variant="danger" message={formError} style={{ marginBottom: 14 }} />}
              {isExternal && <Alert variant="warn" message={t('admin.aiProviders.external_warning')} style={{ marginBottom: 14 }} />}

              <div style={fieldGroupStyle}>
                <label className="fl-label" htmlFor="aiprov-kind">{t('admin.aiProviders.field_kind')}</label>
                <select id="aiprov-kind" name="kind" className="fl-select" value={form.kind} disabled={!!form.id} onChange={(e) => setField('kind', e.target.value)}>
                  {KINDS.map((k) => <option key={k} value={k}>{t(kindKey(k))}</option>)}
                </select>
              </div>

              <div style={fieldGroupStyle}>
                <label className="fl-label" htmlFor="aiprov-name">{t('admin.aiProviders.field_name')}</label>
                <input id="aiprov-name" name="name" ref={nameRef} className="fl-input" type="text" required value={form.name} onChange={(e) => setField('name', e.target.value)} />
              </div>

              <div style={fieldGroupStyle}>
                <label className="fl-label" htmlFor="aiprov-url">{t('admin.aiProviders.field_base_url')}</label>
                <input id="aiprov-url" name="base_url" className="fl-input" type="text" required value={form.base_url} onChange={(e) => setField('base_url', e.target.value)} />
              </div>

              <div style={fieldGroupStyle}>
                <label className="fl-label" htmlFor="aiprov-model">{t('admin.aiProviders.field_default_model')}</label>
                <input id="aiprov-model" name="default_model" className="fl-input" type="text" value={form.default_model} onChange={(e) => setField('default_model', e.target.value)} />
              </div>

              <div style={fieldGroupStyle}>
                <label className="fl-label" htmlFor="aiprov-secret">{t('admin.aiProviders.field_secret')}</label>
                <input
                  id="aiprov-secret"
                  name="secret"
                  className="fl-input"
                  type="password"
                  autoComplete="off"
                  value={form.secret}
                  disabled={!secretsOk}
                  aria-describedby="aiprov-secret-hint"
                  onChange={(e) => setField('secret', e.target.value)}
                />
                <p id="aiprov-secret-hint" style={hintStyle}>
                  {!secretsOk ? t('admin.aiProviders.secrets_missing_field') : form.id ? t('admin.aiProviders.secret_hint_edit') : t('admin.aiProviders.secret_hint_create')}
                </p>
              </div>

              {form.id && form.hadKey && (
                <label style={{ ...checkStyle, marginBottom: 14 }}>
                  <input
                    type="checkbox"
                    name="clear_secret"
                    checked={form.clear_secret}
                    disabled={!!form.secret}
                    onChange={(e) => setField('clear_secret', e.target.checked)}
                    style={{ accentColor: 'var(--fl-accent)' }}
                  />
                  <span>{t('admin.aiProviders.clear_secret')}</span>
                </label>
              )}

              <label style={checkStyle}>
                <input type="checkbox" name="enabled" checked={form.enabled} onChange={(e) => setField('enabled', e.target.checked)} style={{ accentColor: 'var(--fl-accent)' }} />
                <span>{t('admin.aiProviders.field_enabled')}</span>
              </label>
            </Modal.Body>
            <Modal.Footer>
              <Button variant="ghost" onClick={closeForm}>{t('admin.aiProviders.cancel')}</Button>
              <Button variant="primary" type="submit" loading={saving}>{saving ? t('admin.aiProviders.saving') : t('admin.aiProviders.save')}</Button>
            </Modal.Footer>
          </form>
        )}
      </Modal>

      <Modal open={!!toDelete} size="sm" title={t('admin.aiProviders.delete_title')} onClose={() => { if (!deleting) setToDelete(null); }}>
        {toDelete && (
          <>
            <Modal.Body>
              {deleteError && <Alert variant="danger" message={deleteError} style={{ marginBottom: 14 }} />}
              <p style={{ margin: 0, color: 'var(--fl-text)' }}>{t('admin.aiProviders.delete_confirm', { name: toDelete.name })}</p>
            </Modal.Body>
            <Modal.Footer>
              <Button variant="ghost" onClick={() => setToDelete(null)} disabled={deleting}>{t('admin.aiProviders.cancel')}</Button>
              <Button variant="danger" icon={Trash2} loading={deleting} onClick={confirmDelete}>{t('admin.aiProviders.delete_confirm_btn')}</Button>
            </Modal.Footer>
          </>
        )}
      </Modal>
    </section>
  );
}
