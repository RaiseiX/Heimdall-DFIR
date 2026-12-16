import { useState } from 'react';
import PanneauHistorique from './PanneauHistorique';
import VueVersion from './VueVersion';

const SELECTION_INITIALE = { id: 'courant', vueInitiale: 'attribution' };

export default function ModeHistorique({ caseId, live }) {
  const [selection, setSelection] = useState(SELECTION_INITIALE);
  const [versions, setVersions] = useState([]);
  return (
    <div className="fl-hist" data-historique>
      <div className="fl-hist-principal">
        <VueVersion key={`${selection.id}:${selection.rejeuSeq || ''}:${selection.vueInitiale}`} caseId={caseId} selection={selection} versions={versions} />
      </div>
      <aside className="fl-hist-lateral">
        <PanneauHistorique caseId={caseId} live={live} onChoisir={setSelection} onVersions={setVersions} />
      </aside>
    </div>
  );
}
