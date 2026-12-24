import { useState, useEffect, useCallback, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { RefreshCw, CornerDownRight, BookOpen, Link2 } from 'lucide-react';
import { notebookAPI } from '../../utils/api';
import { extraireSources } from '../../utils/notebookSource';
import { Button, Spinner, Alert, EmptyState } from '../ui';
import { decouperEntrees, insererDansSection, preparerEntree, sectionVide, TYPE_ENTREE } from './reportWriting';
import { sectionKeys } from './sections/sectionPlan';
import { useSectionLabel } from './sections/sectionTitles';
import Menu from './editor/Menu';

function Entree({ entree, doc, etat, k }) {
  const sectionLabel = useSectionLabel();
  const { t } = useTranslation();
  const ke = (cle, o) => t(`casedetail.redaction.editeur.${cle}`, o);
  const [menu, setMenu] = useState(null);
  const [insere, setInsere] = useState(null);
  const [echec, setEchec] = useState(false);
  const sources = useMemo(() => extraireSources(entree.texte), [entree.texte]);
  const titre = entree.titre || k('entree_sans_titre');
  const pret = Boolean(doc) && etat === 'synchro';

  const inserer = (cle) => {
    const { texte, source } = preparerEntree(entree.texte);
    const ok = source ? insererDansSection(doc, cle, texte, source) : insererDansSection(doc, cle, texte);
    if (ok) {
      setInsere(cle);
      setEchec(false);
    } else {
      setInsere(null);
      setEchec(true);
    }
  };

  const fermer = useCallback((rendre) => {
    setMenu((m) => {
      if (rendre && m && m.ancre && m.ancre.focus) m.ancre.focus();
      return null;
    });
  }, []);

  const demarrerGlisser = (e) => {
    if (!pret || !e.dataTransfer) return;
    e.dataTransfer.setData(TYPE_ENTREE, JSON.stringify({ texte: entree.texte }));
    e.dataTransfer.effectAllowed = 'copy';
  };

  return (
    <div className="fl-redac-entree" data-entree={entree.id} draggable={pret ? 'true' : 'false'} onDragStart={demarrerGlisser}>
      <div className="fl-redac-entete">
        <span className="fl-redac-entete-titre">{titre}</span>
        {sources.length > 0 && <span className="fl-redac-source"><Link2 size={11} aria-hidden="true" />{k('source_presente')}</span>}
      </div>
      <pre className="fl-redac-corps">{entree.texte}</pre>
      <div className="fl-redac-actions">
        <button
          type="button"
          className="fl-btn fl-btn-ghost fl-btn-sm"
          aria-haspopup="menu"
          aria-expanded={menu ? 'true' : 'false'}
          aria-label={ke('inserer_dans_titre', { titre })}
          disabled={!pret}
          onClick={(e) => { const ancre = e.currentTarget; setMenu((m) => (m ? null : { ancre })); }}
        >
          <CornerDownRight size={12} aria-hidden="true" />
          {ke('inserer_dans')}
        </button>
      </div>
      {menu && (
        <Menu
          nom={ke('inserer_dans_menu')}
          ancre={menu.ancre}
          onFermer={fermer}
          items={sectionKeys(doc).map((cle) => ({
            id: cle,
            libelle: sectionLabel(cle),
            note: sectionVide(doc, cle) ? ke('section_vide_note') : '',
            onSelect: () => { setMenu(null); inserer(cle); },
          }))}
        />
      )}
      {insere && <span className="fl-redac-confirme" role="status">{k('insere', { section: sectionLabel(insere) })}</span>}
      {echec && <span className="fl-redac-echec" role="status">{k('insertion_impossible')}</span>}
    </div>
  );
}

export default function NotebookSourcePane({ caseId, doc, etat }) {
  const { t } = useTranslation();
  const k = (cle, o) => t(`casedetail.redaction.${cle}`, o);
  const [contenu, setContenu] = useState(null);
  const [chargement, setChargement] = useState(false);
  const [erreur, setErreur] = useState(null);

  const charger = useCallback(async () => {
    if (!caseId) return;
    setChargement(true);
    setErreur(null);
    try {
      const r = await notebookAPI.get(caseId);
      setContenu(r.data?.content || '');
    } catch (e) {
      setErreur(e?.response?.data?.error || e?.message || String(e));
    } finally {
      setChargement(false);
    }
  }, [caseId]);

  useEffect(() => { charger(); }, [charger]);

  const entrees = useMemo(() => decouperEntrees(contenu), [contenu]);

  return (
    <section className="fl-redac-carnet" aria-label={k('carnet_titre')}>
      <div className="fl-redac-barre">
        <h2 className="fl-redac-titre"><BookOpen size={12} color="var(--fl-accent)" aria-hidden="true" />{k('carnet_titre')}</h2>
        <span className="fl-redac-espace" />
        <Button size="sm" variant="ghost" icon={RefreshCw} loading={chargement} onClick={charger}>{k('carnet_rafraichir')}</Button>
      </div>
      {erreur && <Alert message={k('carnet_erreur', { detail: erreur })} />}
      {chargement && contenu === null && <Spinner text={k('carnet_chargement')} />}
      {contenu !== null && entrees.length === 0 && <EmptyState icon={BookOpen} title={k('carnet_vide')} />}
      {entrees.length > 0 && (
        <div className="fl-redac-liste">
          {entrees.map((e) => <Entree key={`${e.id}:${e.texte.length}`} entree={e} doc={doc} etat={etat} k={k} />)}
        </div>
      )}
    </section>
  );
}
