import { useCallback, useState } from 'react';

const KEY = 'heimdall_report_rulers';

function read() {
  try {
    return globalThis.localStorage.getItem(KEY) !== 'hidden';
  } catch {
    return true;
  }
}

export default function useRulersPreference() {
  const [visible, setVisible] = useState(read);
  const change = useCallback((next) => {
    setVisible(next);
    try {
      globalThis.localStorage.setItem(KEY, next ? 'visible' : 'hidden');
    } catch {
      return;
    }
  }, []);
  return [visible, change];
}
