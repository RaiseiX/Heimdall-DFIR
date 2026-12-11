import { ySyncPluginKey, absolutePositionToRelativePosition, relativePositionToAbsolutePosition } from '@tiptap/y-tiptap';

function etatSync(editor) {
  const etat = ySyncPluginKey.getState(editor.state);
  return etat && etat.type && etat.binding ? etat : null;
}

export function validerPlages(editor, plages) {
  const typeIa = editor.schema.marks.ia;
  return editor.chain().command(({ tr }) => {
    plages.forEach((p) => tr.removeMark(p.from, p.to, typeIa));
    return true;
  }).run();
}

export function retirerPlages(editor, plages) {
  const sync = etatSync(editor);
  const triees = [...plages].sort((a, b) => a.from - b.from);
  const sauvegardes = triees.map((p) => ({
    rel: sync ? absolutePositionToRelativePosition(p.from, sync.type, sync.binding.mapping) : null,
    repli: p.from,
    contenu: editor.state.doc.slice(p.from, p.to).content.toJSON(),
  }));
  editor.chain().command(({ tr }) => {
    [...triees].reverse().forEach((p) => tr.delete(p.from, p.to));
    return true;
  }).run();
  return () => {
    if (editor.isDestroyed) return false;
    sauvegardes.forEach((s) => {
      if (!s.contenu) return;
      const courant = etatSync(editor);
      let pos = s.repli;
      if (courant && s.rel) {
        const abs = relativePositionToAbsolutePosition(courant.doc, courant.type, s.rel, courant.binding.mapping);
        if (typeof abs === 'number') pos = abs;
      }
      pos = Math.max(0, Math.min(pos, editor.state.doc.content.size));
      editor.chain().insertContentAt(pos, s.contenu).run();
    });
    return true;
  };
}
