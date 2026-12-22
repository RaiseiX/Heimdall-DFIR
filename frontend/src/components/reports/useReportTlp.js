import { useEffect, useState } from 'react';
import { isTlpLevel } from './collab/restriction.js';

export default function useReportTlp(doc) {
  const [level, setLevel] = useState(null);
  useEffect(() => {
    if (!doc) { setLevel(null); return undefined; }
    const meta = doc.getMap('meta');
    const read = () => setLevel(isTlpLevel(meta.get('tlp')) ? meta.get('tlp') : null);
    read();
    meta.observe(read);
    return () => meta.unobserve(read);
  }, [doc]);
  return level;
}
