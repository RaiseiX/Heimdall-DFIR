import { useTranslation } from 'react-i18next';

export default function RapportImport({ rapport, onFermer }) {
  const { t } = useTranslation();
  const k = (c, o) => t(`modeleEditeur.rapport_import.${c}`, o);
  return (
    <section className="fl-mod-bandeau fl-mod-rapport" aria-label={k('titre')}>
      <div className="fl-mod-rapport-corps">
        <h3 className="fl-mod-titre-groupe">{k('titre')}</h3>
        {rapport.length === 0 ? (
          <p className="fl-mod-aide">{k('tout_repris')}</p>
        ) : (
          <>
            <p className="fl-mod-aide">{k('non_repris', { count: rapport.length })}</p>
            <ul className="fl-mod-rapport-liste">
              {rapport.map((l, i) => (
                <li key={`${i}-${l.element}`}><span className="fl-mod-mono">{l.element}</span> · {l.raison}</li>
              ))}
            </ul>
          </>
        )}
      </div>
      <button type="button" className="fl-mod-action" onClick={onFermer}>{k('fermer')}</button>
    </section>
  );
}
