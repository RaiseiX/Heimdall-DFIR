import { SECTIONS_EDITEUR } from '../editor/sections';
import { customSections, orderEntries, readOrder, storedTemplateSections } from './customSections';

const written = ({ key, title }, extra) => ({ type: 'reliee', cle: key, titre: title, obligatoire: false, ...extra });

export function buildPlan(templatePlan, doc, builtInKeys) {
  const custom = customSections(doc).map((section) => written(section, { custom: true }));
  const known = new Set(templatePlan ? templatePlan.ordre.map((entry) => entry.cle) : []);
  const kept = storedTemplateSections(doc).filter(({ key }) => !known.has(key)).map((section) => written(section, { kept: true }));
  const order = readOrder(doc);
  if (!templatePlan && !custom.length && !kept.length && !order.length) return null;
  const stored = new Map(storedTemplateSections(doc).map(({ key, title }) => [key, title]));
  // Text already written keeps the title it was written under, as in the PDF.
  const fromTemplate = (entry) => {
    const title = entry.type !== 'fixe' && stored.get(entry.cle);
    return title && title !== entry.titre.trim() ? { ...entry, titre: title, templateTitle: entry.titre } : entry;
  };
  const base = templatePlan ? templatePlan.ordre.map(fromTemplate) : builtInKeys.map((cle) => ({ type: 'reliee', cle, titre: null, obligatoire: false }));
  const entries = [...base, ...(templatePlan ? [] : kept), ...custom].map((entry) => ({ key: entry.cle, fixed: entry.type === 'fixe', entry }));
  return {
    ordre: orderEntries(entries, order).map(({ entry }) => entry),
    autres: templatePlan ? [...templatePlan.autres, ...kept.map((entry) => entry.cle)] : [],
  };
}

export const movableKeys = (plan) => plan.ordre.filter((entry) => entry.type !== 'fixe').map((entry) => entry.cle);

export function sectionKeys(doc) {
  const plan = buildPlan(null, doc, SECTIONS_EDITEUR);
  return plan ? movableKeys(plan) : SECTIONS_EDITEUR;
}
