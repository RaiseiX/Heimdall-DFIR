import { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { libelleSection } from '../editor/sections';
import { EXTRA_KEYS, TEMPLATE_KEYS, customSections, interimSections, storedTemplateSections } from './customSections';

const NONE = {};
const Titles = createContext({ titles: NONE, templateTitles: NONE });
const EXTRA = new Set(EXTRA_KEYS);

export const readSectionTitles = (doc) => Object.fromEntries([...customSections(doc), ...storedTemplateSections(doc), ...interimSections(doc)].map(({ key, title }) => [key, title]));

export function useSectionTitles(doc) {
  const [titles, setTitles] = useState(() => readSectionTitles(doc));
  useEffect(() => {
    const refresh = () => setTitles((previous) => {
      const next = readSectionTitles(doc);
      return JSON.stringify(previous) === JSON.stringify(next) ? previous : next;
    });
    refresh();
    if (!doc) return undefined;
    doc.on('update', refresh);
    return () => doc.off('update', refresh);
  }, [doc]);
  return titles;
}

export function SectionTitlesProvider({ doc, children }) {
  const titles = useSectionTitles(doc);
  const [templateTitles, setTemplateTitles] = useState(NONE);
  const value = useMemo(() => ({ titles, templateTitles, setTemplateTitles }), [titles, templateTitles]);
  return <Titles.Provider value={value}>{children}</Titles.Provider>;
}

export function usePublishTemplateTitles(plan) {
  const { setTemplateTitles } = useContext(Titles);
  useEffect(() => {
    if (!setTemplateTitles) return undefined;
    const entries = (plan ? plan.ordre : []).filter((e) => e.type !== 'fixe' && TEMPLATE_KEYS.includes(e.cle));
    setTemplateTitles(Object.fromEntries(entries.map((e) => [e.cle, e.titre])));
    return () => setTemplateTitles(NONE);
  }, [plan, setTemplateTitles]);
}

function labeller(t, titles, templateTitles) {
  return (key, versionTitles = null) => {
    if (!EXTRA.has(key)) return libelleSection((name) => t(`casedetail.redaction.${name}`), key);
    const title = (versionTitles || titles)[key];
    if (typeof title === 'string' && title.trim()) return title;
    if (!versionTitles && templateTitles[key]) return templateTitles[key];
    return t(`casedetail.redaction.sections.${versionTitles || key in titles ? 'untitled' : 'deleted'}`);
  };
}

export const sectionLabelFor = (t, doc) => labeller(t, readSectionTitles(doc), NONE);

export function useSectionLabel() {
  const { t } = useTranslation();
  const { titles, templateTitles } = useContext(Titles);
  return useMemo(() => Object.assign(labeller(t, titles, templateTitles), { extraKeys: Object.keys(titles) }), [t, titles, templateTitles]);
}
