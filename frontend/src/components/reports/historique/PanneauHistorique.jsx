import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import JournalHistorique from './JournalHistorique';
import ListeVersions from './ListeVersions';

const LIVE_VIDE = { historique: 0, version: 0 };

export default function PanneauHistorique({ caseId, live = LIVE_VIDE, onChoisir, onVersions }) {
  const { t } = useTranslation();
  const h = (cle) => t(`casedetail.redaction.historique.${cle}`);
  const [onglet, setOnglet] = useState('journal');
  const onglets = [['journal', h('onglet_journal')], ['versions', h('onglet_versions')]];
  return (
    <div className="fl-hist-panneau">
      <div className="fl-hist-onglets" role="tablist" aria-label={h('onglets')}>
        {onglets.map(([cle, libelle]) => (
          <button
            key={cle}
            type="button"
            role="tab"
            id={`fl-hist-onglet-${cle}`}
            className="fl-hist-onglet"
            aria-selected={onglet === cle ? 'true' : 'false'}
            aria-controls="fl-hist-onglet-contenu"
            onClick={() => setOnglet(cle)}
          >
            {libelle}
          </button>
        ))}
      </div>
      <div className="fl-hist-onglet-contenu" id="fl-hist-onglet-contenu" role="tabpanel" aria-labelledby={`fl-hist-onglet-${onglet}`}>
        {onglet === 'journal'
          ? <JournalHistorique caseId={caseId} live={live} onChoisir={onChoisir} />
          : <ListeVersions caseId={caseId} live={live} onChoisir={onChoisir} onVersions={onVersions} />}
      </div>
    </div>
  );
}
