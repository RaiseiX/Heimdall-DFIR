import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useEditeur } from './contexte';
import { lireChemin } from './etatEditeur';

const BASE = ['neutralisation', 'confiance'];

function ListeConfiance({ cle }) {
  const { t } = useTranslation();
  const { etat, modifier, modifiable, saisieActive, erreurs } = useEditeur();
  const k = (c, o) => t(`modeleEditeur.neutralisation.${cle}.${c}`, o);
  const id = useId();
  const [saisie, setSaisie] = useState('');
  const chemin = [...BASE, cle];
  const lue = lireChemin(etat.courant, chemin);
  const valeurs = Array.isArray(lue) ? lue.filter((v) => typeof v === 'string') : [];
  const editable = saisieActive ?? modifiable;
  const prefixe = chemin.join('.');
  const messages = Object.entries(erreurs || {})
    .filter(([c]) => c === prefixe || c.startsWith(`${prefixe}.`))
    .map(([c, message]) => {
      const index = Number(c.slice(prefixe.length + 1));
      return { c, message, valeur: Number.isInteger(index) ? valeurs[index] : undefined };
    });

  const ecrire = (suite) => modifier(chemin, suite, k('titre'));
  const ajouter = () => {
    const v = saisie.trim();
    if (!v || valeurs.includes(v)) return;
    ecrire([...valeurs, v]);
    setSaisie('');
  };

  return (
    <section className="fl-mod-groupe" aria-labelledby={`${id}-t`}>
      <span id={`${id}-t`} className="fl-mod-titre-groupe">{k('titre')}</span>
      <p className="fl-mod-aide">{k('aide')}</p>
      {valeurs.length === 0 ? (
        <p className="fl-mod-aide">{k('vide')}</p>
      ) : (
        <ul className="fl-mod-liste">
          {valeurs.map((v, i) => (
            <li key={v} className="fl-mod-ligne">
              <span className="fl-mod-mono">{v}</span>
              {editable && (
                <button type="button" className="fl-mod-action" aria-label={k('retirer_valeur', { valeur: v })} onClick={() => ecrire(valeurs.filter((_, j) => j !== i))}>
                  {t('modeleEditeur.neutralisation.retirer')}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {editable && (
        <div className="fl-mod-ligne">
          <label className="fl-mod-champ" htmlFor={`${id}-s`}>
            <span className="fl-mod-libelle">{k('ajouter_libelle')}</span>
            <input
              id={`${id}-s`}
              className="fl-mod-saisie"
              value={saisie}
              maxLength={253}
              autoComplete="off"
              spellCheck={false}
              aria-invalid={messages.length ? 'true' : undefined}
              aria-describedby={messages.length ? `${id}-e` : undefined}
              onChange={(e) => setSaisie(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); ajouter(); } }}
            />
          </label>
          <button type="button" className="fl-mod-action fl-mod-action-forte" onClick={ajouter}>{t('modeleEditeur.neutralisation.ajouter')}</button>
        </div>
      )}
      {messages.length > 0 && (
        <ul id={`${id}-e`} className="fl-mod-liste fl-mod-erreur" role="alert">
          {messages.map((m) => <li key={m.c}>{m.valeur ? `${m.valeur} : ${m.message}` : m.message}</li>)}
        </ul>
      )}
    </section>
  );
}

export default function OngletNeutralisation() {
  const { t } = useTranslation();
  return (
    <div className="fl-mod-ruban">
      <ListeConfiance cle="domaines" />
      <ListeConfiance cle="plages" />
      <section className="fl-mod-groupe fl-mod-groupe-texte">
        <span className="fl-mod-libelle">{t('modeleEditeur.neutralisation.portee_titre')}</span>
        <p>{t('modeleEditeur.neutralisation.portee')}</p>
        <p className="fl-mod-aide">{t('modeleEditeur.neutralisation.portee_audit')}</p>
      </section>
    </div>
  );
}
