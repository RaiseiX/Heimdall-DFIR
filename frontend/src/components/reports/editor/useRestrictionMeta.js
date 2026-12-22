import { useCallback, useEffect, useState } from 'react';
import { audienceMetaKey, isTlpLevel, serializeAudiences } from '../collab/restriction.js';

const EMPTY = { tlp: null, sections: {} };

function read(doc, keys) {
  if (!doc) return EMPTY;
  const meta = doc.getMap('meta');
  const sections = {};
  keys.forEach((key) => {
    const value = meta.get(audienceMetaKey(key));
    if (typeof value === 'string') sections[key] = value;
  });
  return { tlp: isTlpLevel(meta.get('tlp')) ? meta.get('tlp') : null, sections };
}

export default function useRestrictionMeta(doc, keys) {
  const [state, setState] = useState(() => read(doc, keys));

  useEffect(() => {
    setState(read(doc, keys));
    if (!doc) return undefined;
    const meta = doc.getMap('meta');
    const refresh = () => setState(read(doc, keys));
    meta.observe(refresh);
    return () => meta.unobserve(refresh);
  }, [doc, keys]);

  const write = useCallback((key, value) => {
    if (!doc) return;
    const meta = doc.getMap('meta');
    doc.transact(() => {
      if (value) meta.set(key, value);
      else if (meta.has(key)) meta.delete(key);
    });
  }, [doc]);

  const setSectionAudiences = useCallback((section, list) => write(audienceMetaKey(section), serializeAudiences(list)), [write]);
  const setReportTlp = useCallback((level) => write('tlp', isTlpLevel(level) ? level : null), [write]);

  return { ...state, setSectionAudiences, setReportTlp };
}
