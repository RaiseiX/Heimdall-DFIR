import { Mark } from '@tiptap/core';

export const NOM_SOURCE = 'source';
export const TYPES_LIEN = ['evenement', 'preuve', 'ioc'];
export const REFS_MAX = 5;

const ID_EVENEMENT = /^[1-9]\d{0,18}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const HEX64 = /^[0-9a-f]{64}$/;

const objetSimple = (v) => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

export function refValide(r) {
  if (!objetSimple(r)) return false;
  const { t, id, v } = r;
  if (!TYPES_LIEN.includes(t) || typeof id !== 'string' || typeof v !== 'string' || !HEX16.test(v)) return false;
  if (t === 'evenement' ? !ID_EVENEMENT.test(id) : !UUID.test(id)) return false;
  return Object.keys(r).every((cle) => {
    if (cle === 't' || cle === 'id' || cle === 'v') return true;
    if (cle === 'd' && t === 'evenement') return typeof r.d === 'string' && HEX16.test(r.d);
    if (cle === 'h' && t === 'preuve') return typeof r.h === 'string' && HEX64.test(r.h);
    return false;
  });
}

export function comparerRefs(a, b) {
  if (a.t !== b.t) return a.t < b.t ? -1 : 1;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
}

export function liensValides(valeur) {
  if (!objetSimple(valeur)) return false;
  const cles = Object.keys(valeur);
  if (cles.length !== 1 || cles[0] !== 'refs') return false;
  const { refs } = valeur;
  if (!Array.isArray(refs) || refs.length < 1 || refs.length > REFS_MAX) return false;
  for (let i = 0; i < refs.length; i += 1) {
    if (!refValide(refs[i])) return false;
    if (i > 0 && comparerRefs(refs[i - 1], refs[i]) >= 0) return false;
  }
  return true;
}

export function copieRef(r) {
  const copie = { t: r.t, id: r.id, v: r.v };
  if (r.t === 'evenement' && r.d !== undefined) copie.d = r.d;
  if (r.t === 'preuve' && r.h !== undefined) copie.h = r.h;
  return copie;
}

export function normaliserRefs(refs) {
  if (!Array.isArray(refs)) return [];
  const parCle = new Map();
  refs.forEach((r) => {
    if (refValide(r)) parCle.set(`${r.t}\u0000${r.id}`, copieRef(r));
  });
  return [...parCle.values()].sort(comparerRefs).slice(0, REFS_MAX);
}

export const cleRef = (r) => `${r.t}:${r.id}:${r.v}`;
export const cleRefs = (refs) => JSON.stringify(refs.map(copieRef));

export const ExtensionSource = Mark.create({
  name: NOM_SOURCE,
  inclusive: false,
  excludes: NOM_SOURCE,

  addAttributes() {
    return { refs: { default: null, renderHTML: () => ({}), parseHTML: () => null } };
  },

  parseHTML() {
    return [];
  },

  renderHTML() {
    return ['span', { class: 'fl-source' }, 0];
  },
});

function refsDeNoeud(noeud, type) {
  if (!noeud || !noeud.isText) return null;
  const marque = noeud.marks.find((m) => m.type === type);
  if (!marque) return null;
  const valeur = { refs: marque.attrs.refs };
  return liensValides(valeur) ? marque.attrs.refs.map(copieRef) : null;
}

export function plagesSource(doc) {
  const type = doc.type.schema.marks[NOM_SOURCE];
  const plages = [];
  if (!type) return plages;
  doc.descendants((bloc, debut) => {
    if (!bloc.isTextblock) return true;
    let courante = null;
    bloc.forEach((enfant, decalage) => {
      const origine = debut + 1 + decalage;
      const refs = refsDeNoeud(enfant, type);
      if (!refs) {
        courante = null;
        return;
      }
      const cle = cleRefs(refs);
      if (courante && courante.cle === cle && courante.to === origine) {
        courante.to = origine + enfant.nodeSize;
      } else {
        courante = { from: origine, to: origine + enfant.nodeSize, refs, cle };
        plages.push(courante);
      }
    });
    return false;
  });
  return plages.map(({ from, to, refs }) => ({ from, to, refs }));
}

export function liensSur(state, pos) {
  if (!state || !Number.isInteger(pos) || pos < 0 || pos > state.doc.content.size) return null;
  const plages = plagesSource(state.doc);
  const dedans = plages.find((p) => p.from < pos && pos < p.to);
  if (dedans) return dedans;
  return plages.find((p) => p.from <= pos && pos <= p.to) || null;
}

function posable(state, from, to) {
  const code = state.schema.marks.code;
  let ok = true;
  state.doc.nodesBetween(from, to, (noeud) => {
    if (noeud.type.name === 'codeBlock') ok = false;
    if (noeud.isText && code && noeud.marks.some((m) => m.type === code)) ok = false;
    return ok;
  });
  return ok;
}

function appliquer(editor, from, to, refs) {
  if (!editor || editor.isDestroyed || !editor.isEditable) return false;
  const { state, view } = editor;
  const type = state.schema.marks[NOM_SOURCE];
  if (!type || !Number.isInteger(from) || !Number.isInteger(to) || !(from < to) || from < 0 || to > state.doc.content.size) return false;
  if (!liensValides({ refs })) return false;
  if (!posable(state, from, to)) return false;
  view.dispatch(state.tr.removeMark(from, to, type).addMark(from, to, type.create({ refs })));
  return true;
}

export function poserSource(editor, from, to, refs) {
  if (!Array.isArray(refs) || refs.length < 1 || refs.length > REFS_MAX) return false;
  const nettes = normaliserRefs(refs);
  if (nettes.length !== refs.length) return false;
  return appliquer(editor, from, to, nettes);
}

export function retirerSource(editor, plage) {
  if (!editor || editor.isDestroyed || !editor.isEditable || !plage) return false;
  const { state, view } = editor;
  const type = state.schema.marks[NOM_SOURCE];
  if (!type || !(plage.from < plage.to) || plage.to > state.doc.content.size) return false;
  view.dispatch(state.tr.removeMark(plage.from, plage.to, type));
  return true;
}

export function ajouterRef(editor, plage, ref) {
  if (!plage || !refValide(ref)) return false;
  const existe = plage.refs.some((r) => r.t === ref.t && r.id === ref.id);
  if (!existe && plage.refs.length >= REFS_MAX) return false;
  return appliquer(editor, plage.from, plage.to, normaliserRefs([...plage.refs, ref]));
}

export function ajouterRefs(editor, plage, refs) {
  if (!plage || !Array.isArray(refs) || refs.length === 0 || !refs.every(refValide)) return false;
  const union = normaliserRefs([...plage.refs, ...refs]);
  const distinctes = new Set([...plage.refs, ...refs].map((r) => `${r.t}\u0000${r.id}`));
  if (union.length !== distinctes.size || union.length > REFS_MAX) return false;
  return appliquer(editor, plage.from, plage.to, union);
}

export function retirerRef(editor, plage, ref) {
  if (!plage || !ref) return false;
  if (!plage.refs.some((r) => r.t === ref.t && r.id === ref.id)) return false;
  const restantes = plage.refs.filter((r) => !(r.t === ref.t && r.id === ref.id));
  if (restantes.length === 0) return retirerSource(editor, plage);
  return appliquer(editor, plage.from, plage.to, restantes);
}

export function marquerVerifie(editor, plage, refAncienne, refCourante) {
  if (!plage || !refAncienne || !refCourante) return false;
  const cible = plage.refs.find((r) => r.t === refAncienne.t && r.id === refAncienne.id && r.v === refAncienne.v);
  if (!cible || refCourante.t !== cible.t) return false;
  const remplacee = { ...copieRef(cible), id: refCourante.id, v: refCourante.v };
  if (!refValide(remplacee)) return false;
  const autres = plage.refs.filter((r) => r !== cible && !(r.t === remplacee.t && r.id === remplacee.id));
  return appliquer(editor, plage.from, plage.to, normaliserRefs([...autres, remplacee]));
}

export function empreinteAbregee(valeur) {
  if (typeof valeur !== 'string' || valeur.length < 12) return typeof valeur === 'string' ? valeur : '';
  return `${valeur.slice(0, 4)}…${valeur.slice(-4)}`;
}

export function horodatageUtc(ts) {
  if (typeof ts !== 'string' || !ts) return '';
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return '';
  return `${date.toISOString().slice(0, 10)} ${date.toISOString().slice(11, 19)} UTC`;
}
