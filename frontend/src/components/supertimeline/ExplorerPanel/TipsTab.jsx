import { useState } from 'react';
import { ChevronRight, ChevronDown } from 'lucide-react';
import { useTranslation } from 'react-i18next';

const S = {
  section: { borderBottom: '1px solid var(--fl-panel)', paddingBottom: 8, marginBottom: 2 },
  heading: {
    fontSize: 9, color: 'var(--fl-muted)',
    fontWeight: 700, fontFamily: 'var(--f-mono, "JetBrains Mono", monospace)',
    display: 'flex', alignItems: 'center', gap: 4, cursor: 'pointer',
    padding: '6px 12px 4px',
    userSelect: 'none',
  },
  body: { padding: '0 12px 4px' },
  row: { display: 'flex', alignItems: 'flex-start', gap: 7, marginBottom: 7 },
  badge: {
    flexShrink: 0, fontFamily: 'var(--f-mono, "JetBrains Mono", monospace)', fontSize: 9, fontWeight: 700,
    whiteSpace: 'nowrap', marginTop: 1,
  },
  desc: { fontSize: 10, color: 'var(--fl-muted)', fontFamily: 'var(--f-mono, "JetBrains Mono", monospace)', lineHeight: 1.5 },
  code: {
    display: 'inline-block', background: 'var(--fl-panel)', color: 'var(--fl-purple)',
    border: '1px solid var(--fl-raised)', borderRadius: 3,
    fontFamily: 'var(--f-mono, "JetBrains Mono", monospace)', fontSize: 9, padding: '0px 4px', marginTop: 2,
  },
  kbd: {
    display: 'inline-block', background: 'var(--fl-panel)', color: 'var(--fl-dim)',
    border: '1px solid var(--fl-subtle)', borderRadius: 3,
    fontFamily: 'var(--f-mono, "JetBrains Mono", monospace)', fontSize: 9, padding: '0px 5px',
  },
};

function Section({ title, defaultOpen = false, children }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div style={S.section}>
      <div style={S.heading} onClick={() => setOpen(v => !v)}>
        {open
          ? <ChevronDown size={9} style={{ color: 'var(--fl-accent)' }} />
          : <ChevronRight size={9} />}
        {title}
      </div>
      {open && <div style={S.body}>{children}</div>}
    </div>
  );
}

function Row({ badge, badgeColor = 'var(--fl-accent)', children }) {
  return (
    <div style={S.row}>
      <span style={{ ...S.badge, color: badgeColor }}>
        {badge}
      </span>
      <span style={S.desc}>{children}</span>
    </div>
  );
}

const OPS = [
  { op: 'contains',     color: 'var(--fl-accent)', desc: 'op_contains' },
  { op: 'not contains', color: 'var(--fl-purple)', desc: 'op_not_contains' },
  { op: 'equals',       color: 'var(--fl-ok)', desc: 'op_equals' },
  { op: 'not equals',   color: 'var(--fl-danger)', desc: 'op_not_equals' },
  { op: 'starts with',  color: 'var(--fl-gold)', desc: 'op_starts_with' },
  { op: 'ends with',    color: 'var(--fl-gold)', desc: 'op_ends_with' },
  { op: 'regex',        color: 'var(--fl-purple)', desc: 'op_regex', example: '^cmd\\.exe$' },
  { op: 'is empty',     color: 'var(--fl-muted)', desc: 'op_empty' },
  { op: 'is not empty', color: 'var(--fl-dim)', desc: 'op_not_empty' },
];

const PREFIXES = [
  { prefix: 'host:',   color: 'var(--fl-purple)', desc: 'prefix_host',   example: 'host:DC01' },
  { prefix: 'user:',   color: 'var(--fl-pink)',   desc: 'prefix_user',   example: 'user:Administrator' },
  { prefix: 'type:',   color: 'var(--fl-ok)',     desc: 'prefix_type',   example: 'type:evtx' },
  { prefix: 'tool:',   color: 'var(--fl-accent)', desc: 'prefix_tool',   example: 'tool:Hayabusa' },
  { prefix: 'eid:',    color: 'var(--fl-dim)',    desc: 'prefix_eid',    example: 'eid:4624' },
  { prefix: 'ext:',    color: 'var(--fl-dim)',    desc: 'prefix_ext',    example: 'ext:ps1' },
  { prefix: 'tag:',    color: 'var(--fl-purple)', desc: 'prefix_tag',    example: 'tag:T1059' },
  { prefix: 'sev:',    color: 'var(--fl-danger)', desc: 'prefix_sev',    example: 'sev:critical' },
  { prefix: 'after:',  color: 'var(--fl-gold)',   desc: 'prefix_after',  example: 'after:2024-01-15' },
  { prefix: 'before:', color: 'var(--fl-gold)',   desc: 'prefix_before', example: 'before:2024-06-01' },
];

const SEARCH_KEYS = [
  { key: '/', desc: 'key_focus' },
  { key: 'Ctrl+K', desc: 'key_focus' },
  { key: 'Enter', desc: 'key_enter' },
  { key: 'Esc', desc: 'key_esc' },
];

const SHORTCUTS = [
  { key: 'd', desc: 'sc_d' },
  { key: 'Esc', desc: 'sc_esc' },
  { key: '↑ ↓', desc: 'sc_arrows' },
  { key: 'Ctrl+C', desc: 'sc_copy' },
  { key: 'key_ctrl_click', desc: 'sc_ctrl_click', translate: true },
  { key: 'key_shift_click', desc: 'sc_shift_click', translate: true },
  { key: 'key_drag', desc: 'sc_drag', translate: true },
];

const COLUMNS = [
  ['col_description', 'var(--fl-dim)'], ['col_host', 'var(--fl-purple)'], ['col_user', 'var(--fl-pink)'],
  ['col_tool', 'var(--fl-accent)'], ['col_ext', 'var(--fl-dim)'],
];

const SUBHEAD = { fontSize: 9, color: 'var(--fl-muted)', marginBottom: 5, fontFamily: 'var(--f-mono, "JetBrains Mono", monospace)' };

function Kbd({ children }) {
  return <span data-kbd style={S.kbd}>{children}</span>;
}

export default function TipsTab() {
  const { t } = useTranslation();
  const k = key => t(`timeline.tips.${key}`);
  return (
    <div style={{ flex: 1, overflowY: 'auto', overflowX: 'hidden', paddingTop: 4 }}>

      <Section title={k('search_title')} defaultOpen>
        <div style={{ ...S.desc, marginBottom: 8 }}>{k('search_free')}</div>
        <div style={{ ...S.desc, marginBottom: 8 }}>{k('search_exclude')}</div>
        <div style={SUBHEAD}>{k('keys')}</div>
        {SEARCH_KEYS.map(row => (
          <div key={row.key} style={S.row}>
            <Kbd>{row.key}</Kbd>
            <span style={S.desc}>{k(row.desc)}</span>
          </div>
        ))}
      </Section>

      <Section title={k('prefixes_title')} defaultOpen>
        <div style={{ ...S.desc, marginBottom: 8 }}>{k('prefixes_intro')}</div>
        {PREFIXES.map(p => (
          <Row key={p.prefix} badge={p.prefix} badgeColor={p.color}>
            {k(p.desc)} {k('example')} <span style={S.code}>{p.example}</span>
          </Row>
        ))}
      </Section>

      <Section title={k('columns_title')}>
        <div style={{ ...S.desc, marginBottom: 8 }}>{k('columns_intro')}</div>
        <div style={SUBHEAD}>{k('columns_filterable')}</div>
        <div style={{ ...S.desc, marginBottom: 8, lineHeight: 1.7 }}>
          {COLUMNS.map(([name, color], i) => (
            <span key={name}>
              {i > 0 && ' · '}
              <span style={{ color }}>{k(name)}</span>
            </span>
          ))}
        </div>
        <div style={SUBHEAD}>{k('operators')}</div>
        {OPS.map(o => (
          <Row key={o.op} badge={o.op} badgeColor={o.color}>
            {k(o.desc)}{o.example && <> <span style={S.code}>{o.example}</span></>}
          </Row>
        ))}
      </Section>

      <Section title={k('shortcuts_title')} defaultOpen>
        {SHORTCUTS.map(row => (
          <div key={row.desc} style={S.row}>
            <Kbd>{row.translate ? k(row.key) : row.key}</Kbd>
            <span style={S.desc}>{k(row.desc)}</span>
          </div>
        ))}
      </Section>

    </div>
  );
}
