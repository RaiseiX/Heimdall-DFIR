import { useEffect, useState, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useToast } from '../components/ui/Toast';
import { controlStyle, controlHover } from '../components/ui/controlIdiom';
import { useParams, useSearchParams, useOutletContext } from 'react-router-dom';
import { QUERY_KEYS } from '../components/supertimeline/utils/timelineFilterKeys';
import TimelineHeatmap from '../components/timeline/TimelineHeatmap';
import { useTimelineStore } from '../components/supertimeline/store/useTimelineStore';
import { splitCounts } from '../components/supertimeline/utils/timelineUtils';
import { timelineRulesAPI } from '../utils/api';
import { sortRules } from '../utils/colorRulesEngine';
import CommandBar  from '../components/supertimeline/CommandBar/CommandBar';
import EventGrid   from '../components/supertimeline/EventGrid/EventGrid';
import StatusBar   from '../components/supertimeline/StatusBar/StatusBar';
import DetailPanel from '../components/supertimeline/DetailPanel/DetailPanel';
import ContextPanel from '../components/supertimeline/ContextPanel/ContextPanel';
import TipsTab     from '../components/supertimeline/ExplorerPanel/TipsTab';
import TimelineDiff from '../components/supertimeline/TimelineDiff/TimelineDiff';
import TimelineNotices from '../components/supertimeline/TimelineNotices';

const ID_FOCUS = /^[1-9]\d{0,18}$/;

export function ligneFocus(records, focus) {
  if (typeof focus !== 'string' || !ID_FOCUS.test(focus) || !Array.isArray(records)) return null;
  return records.find((r) => r && String(r.id) === focus) || null;
}

const SEGMENT_ROW = { display: 'flex', alignItems: 'center', gap: 16 };

export default function SuperTimelinePage() {
  const { id: routeId, caseId: routeCaseId_, collectionId: routeEvidenceId } = useParams();
  const [searchParams] = useSearchParams();
  const shellCtx = useOutletContext() || {};
  const routeCaseId = shellCtx.caseId || routeId || routeCaseId_;
  const { setCaseId, setFilter, setColorRules, loadTimeline, loadHostTime,
          artifactTypes, startTime, endTime, records, openDetail, loading,
          caseId: dossierStore, evidenceId: pieceStore } = useTimelineStore();
  const { t } = useTranslation();
  const { toast } = useToast();
  const focusTraite = useRef(null);
  const chargementDebute = useRef(null);
  const [showDiff, setShowDiff] = useState(false);
  const [showHeatmap, setShowHeatmap] = useState(false);

  useEffect(() => {
    const caseId = routeCaseId || searchParams.get('caseId');
    if (!caseId) return;

    setCaseId(caseId, routeEvidenceId || null);

    for (const cle of QUERY_KEYS) {
      const v = searchParams.get(cle);
      if (v !== null && v !== '') setFilter(cle, v);
    }
    const initResultId = searchParams.get('resultId');
    const initHuntId   = searchParams.get('huntId');
    if (initResultId) setFilter('resultId', initResultId);
    if (initHuntId)   setFilter('huntId', initHuntId);

    timelineRulesAPI.list(caseId)
      .then(r => {
        const rules = r.data?.rules || r.data || [];
        setColorRules(sortRules(Array.isArray(rules) ? rules : []));
      })
      .catch(() => setColorRules([]))
      .finally(() => { loadTimeline(); loadHostTime(); });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeCaseId, routeEvidenceId]);

  const focus = searchParams.get('focus');
  const dossierCible = routeCaseId || searchParams.get('caseId');
  const cleFocus = focus && dossierCible ? `${dossierCible}|${routeEvidenceId || ''}|${focus}` : null;
  const surCeDossier = Boolean(dossierCible) && dossierStore === dossierCible && (pieceStore || null) === (routeEvidenceId || null);

  useEffect(() => {
    if (!cleFocus || focusTraite.current === cleFocus || !surCeDossier) return;
    const ligne = ligneFocus(records, focus);
    if (!ligne) return;
    focusTraite.current = cleFocus;
    openDetail(ligne.id);
  }, [cleFocus, focus, surCeDossier, records, openDetail]);

  useEffect(() => {
    if (!cleFocus || !surCeDossier) return;
    if (loading) {
      chargementDebute.current = cleFocus;
      return;
    }
    if (chargementDebute.current !== cleFocus || focusTraite.current === cleFocus) return;
    if (ligneFocus(records, focus)) return;
    focusTraite.current = cleFocus;
    toast.info(t('liens.focus_introuvable'));
  }, [cleFocus, focus, surCeDossier, loading, records, toast, t]);

  return (
    <div style={{ height: '100%', background: 'var(--fl-bg)', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
      <HeaderStrip showDiff={showDiff} setShowDiff={setShowDiff}
        showHeatmap={showHeatmap} setShowHeatmap={setShowHeatmap} />
      <TimelineNotices />
      <CommandBar />
      <div style={{ flex: 1, display: 'flex', overflow: 'hidden' }}>
        <EventGrid />
        <DetailPanel />
        <ContextPanel />
      </div>
      {showHeatmap && (
        <div style={{ borderTop: '1px solid var(--fl-border)', background: 'var(--fl-panel)', overflowX: 'auto', flexShrink: 0 }}>
          <TimelineHeatmap caseId={routeCaseId} availTypes={artifactTypes}
            startTime={startTime} endTime={endTime} />
        </div>
      )}
      {showDiff && <TimelineDiff caseId={routeCaseId} />}
      <StatusBar />
    </div>
  );
}

const fmtCount = (n, locale) => Number(n || 0).toLocaleString(locale || undefined);

function HeaderStrip({ showDiff, setShowDiff, showHeatmap, setShowHeatmap }) {
  const { t, i18n } = useTranslation();
  const { total, undated, caseId, nature, setNature } = useTimelineStore();
  const { dated } = splitCounts(total, undated);
  const [tipsOpen, setTipsOpen] = useState(false);
  const panelRef = useRef(null);

  useEffect(() => {
    if (!tipsOpen) return;
    function handler(e) {
      if (panelRef.current && !panelRef.current.contains(e.target)) setTipsOpen(false);
    }
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, [tipsOpen]);

  const MONO = 'var(--f-mono, "JetBrains Mono", monospace)';
  return (
    <div style={{ height: 46, background: 'var(--fl-bg)', borderBottom: '1px solid var(--fl-border)',
      display: 'flex', alignItems: 'center', padding: '0 18px', gap: 12, flexShrink: 0 }}>
      <span style={{ fontSize: 15, fontWeight: 600, fontFamily: 'var(--f-display, var(--f-ui))', letterSpacing: '-0.01em', color: 'var(--fl-text)' }}>Super Timeline</span>
      {caseId && total > 0 && (
        <span style={{ fontSize: 11.5, fontFamily: MONO, color: 'var(--fl-muted)', fontFeatureSettings: '"tnum"' }}>
          <span style={{ color: 'var(--fl-dim)' }}>{fmtCount(dated, i18n.language)}</span>{' '}
          {t('timeline.header.events', { count: dated })}
          {undated > 0 && (
            <>
              <span style={{ color: 'var(--fl-subtle)', margin: '0 6px' }}>·</span>
              {fmtCount(undated, i18n.language)}{' '}
              {t('timeline.header.inventory', { count: undated })}
            </>
          )}
        </span>
      )}
      {caseId && undated > 0 && (
        <div style={SEGMENT_ROW} role="group" aria-label={t('timeline.nature_label')}>
          {['all', 'dated', 'undated'].map(key => {
            const on = (nature || 'all') === key;
            return (
              <button key={key} onClick={() => setNature(key)} aria-pressed={on}
                style={controlStyle(on)} {...controlHover(on)}>
                {t(`timeline.nature_${key}`)}
              </button>
            );
          })}
        </div>
      )}
      <div style={{ flex: 1 }} />
      <button
        onClick={() => setShowHeatmap(v => !v)}
        title={t('timeline.heatmap_title')}
        aria-pressed={showHeatmap}
        style={controlStyle(showHeatmap)} {...controlHover(showHeatmap)}
      >{t('timeline.heatmap_label')}</button>
      <button
        onClick={() => setShowDiff(v => !v)}
        title={t('timeline.diff_title')}
        aria-pressed={showDiff}
        style={controlStyle(showDiff)} {...controlHover(showDiff)}
      >{t('timeline.diff_label')}</button>
      <div ref={panelRef} style={{ position: 'relative' }}>
        <button
          onClick={() => setTipsOpen(v => !v)}
          title={t('timeline.help_title')}
          aria-pressed={tipsOpen}
          style={controlStyle(tipsOpen)} {...controlHover(tipsOpen)}
        >?</button>
        {tipsOpen && (
          <div style={{
            position: 'absolute', top: '100%', right: 0, marginTop: 6, zIndex: 2000,
            width: 280, maxHeight: 'calc(100vh - 80px)',
            background: 'var(--fl-panel)', border: '1px solid var(--fl-border)', borderRadius: 8,
            boxShadow: 'var(--fl-shadow-lg)',
            display: 'flex', flexDirection: 'column', overflow: 'hidden',
          }}>
            <div style={{ padding: '9px 12px 7px', borderBottom: '1px solid var(--fl-border2)',
              fontSize: 9, color: 'var(--fl-muted)', fontWeight: 600, fontFamily: MONO, flexShrink: 0 }}>
              {t('timeline.help_header')}
            </div>
            <TipsTab />
          </div>
        )}
      </div>
    </div>
  );
}
