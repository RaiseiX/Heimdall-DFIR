import { Fragment } from 'react';
import { segmenterCorps } from './mentionsPersonnes';

export default function CorpsCommentaire({ corps, resoudre, inconnue }) {
  const segments = segmenterCorps(corps);
  return (
    <>
      {segments.map((s, i) => {
        if (s.type === 'texte') return <Fragment key={i}>{s.texte}</Fragment>;
        const personne = resoudre(s.id);
        if (!personne) return <span key={i} className="fl-revue-mention fl-revue-mention-inconnue">{`@${inconnue}`}</span>;
        return <span key={i} className="fl-revue-mention">{`@${personne.nom}`}</span>;
      })}
    </>
  );
}
