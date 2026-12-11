import { getMarkRange } from '@tiptap/core';

export function etatSection(editor) {
  if (!editor || editor.isDestroyed) return { mots: 0, ia: 0 };
  const doc = editor.state.doc;
  const texte = doc.textBetween(0, doc.content.size, ' ', ' ').trim();
  const mots = texte ? texte.split(/\s+/).length : 0;
  const typeIa = editor.schema.marks.ia;
  let ia = 0;
  doc.descendants((noeud) => {
    if (!noeud.isTextblock) return true;
    let precedent = false;
    noeud.forEach((enfant) => {
      const marque = enfant.isText && typeIa.isInSet(enfant.marks) !== undefined;
      if (marque && !precedent) ia += 1;
      precedent = marque;
    });
    return false;
  });
  return { mots, ia };
}

export function plagesIa(editor, from, to) {
  const typeIa = editor.schema.marks.ia;
  const doc = editor.state.doc;
  if (from === to) {
    const plage = getMarkRange(doc.resolve(from), typeIa);
    return plage ? [{ from: plage.from, to: plage.to }] : [];
  }
  const plages = [];
  doc.nodesBetween(from, to, (noeud, pos) => {
    if (!noeud.isText || !typeIa.isInSet(noeud.marks)) return true;
    const debut = pos;
    const fin = pos + noeud.nodeSize;
    const derniere = plages[plages.length - 1];
    if (derniere && derniere.to === debut) derniere.to = fin;
    else plages.push({ from: debut, to: fin });
    return true;
  });
  return plages;
}

export function prochainePlageIa(editor, apres = -1) {
  const total = editor.state.doc.content.size;
  const plages = plagesIa(editor, 0, total);
  return plages.find((p) => p.from > apres) || null;
}
