import { useCallback, useEffect, useState } from 'react';

export default function useModifiable(editor, extension) {
  const [, forcer] = useState(0);
  const modifiable = useCallback(() => {
    const regle = extension && extension.options ? extension.options.modifiable : null;
    return Boolean(editor && editor.isEditable) && (typeof regle === 'function' ? regle() !== false : true);
  }, [editor, extension]);

  useEffect(() => {
    if (!editor) return undefined;
    let dernier = modifiable();
    const surTransaction = () => {
      const suivant = modifiable();
      if (suivant !== dernier) {
        dernier = suivant;
        forcer((n) => n + 1);
      }
    };
    editor.on('transaction', surTransaction);
    return () => { editor.off('transaction', surTransaction); };
  }, [editor, modifiable]);

  return { modifiable, peut: modifiable() };
}
