import { useEffect, useState } from 'react';

export const REESSAYABLES = new Set(['limite', 'releve_en_cours', 'delai', 'reseau', 'illisible']);

export function useCompteARebours(secondes) {
  const [reste, setReste] = useState(secondes || 0);
  useEffect(() => {
    setReste(secondes || 0);
    if (!secondes) return undefined;
    const minuterie = setInterval(() => {
      setReste((n) => {
        if (n <= 1) {
          clearInterval(minuterie);
          return 0;
        }
        return n - 1;
      });
    }, 1000);
    return () => clearInterval(minuterie);
  }, [secondes]);
  return reste;
}

export default function ErreurAnalyse({ erreur, k, onReessayer, occupe = false, classe = 'fl-bloc-erreur' }) {
  const reste = useCompteARebours(erreur ? erreur.delai : 0);
  if (!erreur) return null;
  const secondes = erreur.delai || 0;
  const texte = k(`err_${erreur.code}`, { secondes });
  const reessayable = Boolean(onReessayer) && REESSAYABLES.has(erreur.code);
  return (
    <p className={classe} role="alert">
      {texte}
      {reessayable && (
        <>
          {' '}
          <button type="button" className="fl-redac-action" disabled={occupe || reste > 0} onClick={onReessayer}>
            {reste > 0 ? k('reessayer_dans', { secondes: reste }) : k('reessayer')}
          </button>
        </>
      )}
    </p>
  );
}
