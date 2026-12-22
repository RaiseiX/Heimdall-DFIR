import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { appliquerChoix, etiquetteUnique, lireRequeteMention } from './mentionsPersonnes';
import { useRecherchePersonnes } from './usePersonnes';

export default function ChampMention({ id, libelle, valeur, onChange, table, onTable, caseId, ajouter, rows = 3 }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.revue.commentaires.${cle}`, o);
  const listeId = `${useId()}-liste`;
  const champ = useRef(null);
  const curseurSuivant = useRef(null);
  const [caret, setCaret] = useState(0);
  const [ferme, setFerme] = useState(null);
  const [index, setIndex] = useState(0);

  const lu = lireRequeteMention(valeur, caret);
  const ouvert = Boolean(lu) && ferme !== lu.debut;
  const recherche = useRecherchePersonnes({ caseId, requete: ouvert ? lu.requete : '', actif: ouvert, ajouter });
  const items = ouvert ? recherche.items : [];
  const actif = items.length ? Math.min(index, items.length - 1) : -1;
  const requeteCourante = ouvert ? lu.requete : null;

  useEffect(() => { setIndex(0); }, [requeteCourante]);

  useLayoutEffect(() => {
    if (curseurSuivant.current !== null && champ.current) {
      champ.current.setSelectionRange(curseurSuivant.current, curseurSuivant.current);
      curseurSuivant.current = null;
    }
  }, [valeur]);

  const choisir = (p) => {
    if (!lu) return;
    const label = etiquetteUnique(p, table);
    const suite = appliquerChoix(valeur, lu, label.slice(1));
    if (!table.some((l) => l.label === label && l.id === p.id)) onTable([...table, { label, id: p.id }]);
    curseurSuivant.current = suite.curseur;
    setCaret(suite.curseur);
    onChange(suite.valeur);
  };

  const surTouche = (e) => {
    if (!ouvert) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      setFerme(lu.debut);
      return;
    }
    if (items.length === 0) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setIndex((actif + 1) % items.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setIndex((actif - 1 + items.length) % items.length);
    } else if (e.key === 'Enter' || e.key === 'Tab') {
      e.preventDefault();
      choisir(items[actif]);
    }
  };

  const synchroniser = (e) => setCaret(e.target.selectionStart ?? e.target.value.length);

  let message = null;
  if (ouvert) {
    if (recherche.statut === 'chargement') message = { texte: k('mention_chargement'), alerte: false };
    else if (recherche.statut === 'vide') message = { texte: k('mention_aucune'), alerte: false };
    else if (recherche.statut === 'erreur') message = { texte: k('mention_erreur'), alerte: true };
    else if (recherche.statut === 'limite') message = { texte: k('mention_limite'), alerte: true };
  }
  const annonce = message ? message.texte : (items.length ? k('mention_resultats', { count: items.length }) : '');

  return (
    <div className="fl-revue-champ-mention">
      <textarea
        id={id}
        ref={champ}
        className="fl-revue-champ"
        rows={rows}
        value={valeur}
        aria-label={libelle}
        role="combobox"
        aria-autocomplete="list"
        aria-haspopup="listbox"
        aria-expanded={ouvert ? 'true' : 'false'}
        aria-controls={ouvert ? listeId : undefined}
        aria-activedescendant={ouvert && actif >= 0 ? `${listeId}-${actif}` : undefined}
        onChange={(e) => { setFerme(null); onChange(e.target.value); synchroniser(e); }}
        onKeyDown={surTouche}
        onKeyUp={(e) => { if (e.key.startsWith('Arrow') && !ouvert) synchroniser(e); }}
        onClick={synchroniser}
        onSelect={synchroniser}
      />
      {ouvert && (
        <div className="fl-revue-mentions" onMouseDown={(e) => e.preventDefault()}>
          {items.length > 0 && (
            <ul id={listeId} role="listbox" className="fl-revue-mentions-liste" aria-label={k('mention_liste')}>
              {items.map((p, i) => (
                <li
                  key={p.id}
                  id={`${listeId}-${i}`}
                  role="option"
                  aria-selected={i === actif ? 'true' : 'false'}
                  className="fl-revue-mention-option"
                  onClick={() => choisir(p)}
                >
                  <span>{p.nom}</span>
                  <span className="fl-revue-mention-compte">{p.username}</span>
                </li>
              ))}
            </ul>
          )}
          {message && <p className={message.alerte ? 'fl-revue-erreur' : 'fl-revue-info'}>{message.texte}</p>}
          <p className="fl-revue-info">{k('mention_aide')}</p>
        </div>
      )}
      <span className="sr-only" role="status">{annonce}</span>
    </div>
  );
}
