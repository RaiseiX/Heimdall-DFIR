import { Node } from '@tiptap/core';

export const TYPES_MENTION = ['hote', 'compte', 'preuve', 'ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'chemin'];
export const TYPES_IOC = ['ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256'];

const INVISIBLES = /[\u0000-\u001F\u007F-\u009F​-‏‪-‮⁦-⁩﻿]/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EMPREINTE = /^[0-9a-f]{64}$/;
const LONGUEUR_MAX = 256;
const OCTETS_CHEMIN_MAX = 2000;
const encodeur = new TextEncoder();

const chaineValide = (v) => typeof v === 'string' && v.length >= 1 && v.length <= LONGUEUR_MAX && !INVISIBLES.test(v);

const cheminValide = (v) => typeof v === 'string' && v.length >= 1 && !INVISIBLES.test(v) && encodeur.encode(v).length <= OCTETS_CHEMIN_MAX;

export function mentionValide(attrs) {
  if (!attrs || typeof attrs !== 'object') return false;
  const { type, id, libelle, empreinte } = attrs;
  if (!TYPES_MENTION.includes(type)) return false;
  if (type === 'chemin') {
    if (!cheminValide(id) || id !== id.trim() || libelle !== id) return false;
    return empreinte === null || empreinte === undefined;
  }
  if (!chaineValide(id) || !chaineValide(libelle)) return false;
  if (type === 'hote' || type === 'compte') {
    if (id !== id.trim() || libelle !== id) return false;
  } else if (!UUID.test(id)) {
    return false;
  }
  if (empreinte !== null && empreinte !== undefined) {
    if (type !== 'preuve' || typeof empreinte !== 'string' || !EMPREINTE.test(empreinte)) return false;
  }
  return true;
}

function attributsDe(element) {
  const empreinte = element.getAttribute('data-empreinte');
  return {
    type: element.getAttribute('data-mention'),
    id: element.getAttribute('data-id'),
    libelle: element.getAttribute('data-libelle'),
    empreinte: empreinte || null,
  };
}

function decorationsDe(decorations) {
  for (const d of decorations || []) {
    if (d && d.spec && typeof d.spec.statut === 'string') return d.spec;
  }
  return null;
}

export const Mention = Node.create({
  name: 'mention',
  inline: true,
  group: 'inline',
  atom: true,
  selectable: true,
  draggable: false,

  addOptions() {
    return { caseId: null };
  },

  extendNodeSchema() {
    return { leafText: (node) => (typeof node.attrs.libelle === 'string' ? node.attrs.libelle : '') };
  },

  addAttributes() {
    const attribut = () => ({ default: null, renderHTML: () => ({}), parseHTML: () => null });
    return { type: attribut(), id: attribut(), libelle: attribut(), empreinte: attribut() };
  },

  parseHTML() {
    const dossier = this.options.caseId ? String(this.options.caseId) : null;
    return [
      {
        tag: 'span[data-mention]',
        getAttrs: (element) => {
          if (!dossier || element.getAttribute('data-dossier') !== dossier) return false;
          const attrs = attributsDe(element);
          return mentionValide(attrs) ? attrs : false;
        },
      },
    ];
  },

  renderHTML({ node }) {
    const { type, id, libelle, empreinte } = node.attrs;
    const attributs = { 'data-mention': type, 'data-id': id, 'data-libelle': libelle };
    if (empreinte) attributs['data-empreinte'] = empreinte;
    if (this.options.caseId) attributs['data-dossier'] = String(this.options.caseId);
    return ['span', attributs, typeof libelle === 'string' ? libelle : ''];
  },

  renderText({ node }) {
    return typeof node.attrs.libelle === 'string' ? node.attrs.libelle : '';
  },

  addNodeView() {
    return ({ node, decorations }) => {
      const dom = document.createElement('span');
      dom.className = 'fl-mention';
      dom.setAttribute('contenteditable', 'false');
      const afficher = (courant, decos) => {
        dom.setAttribute('data-mention', courant.attrs.type || '');
        const spec = decorationsDe(decos);
        dom.textContent = spec && spec.statut === 'hors_dossier' && spec.etiquette ? spec.etiquette : (courant.attrs.libelle || '');
      };
      afficher(node, decorations);
      return {
        dom,
        update: (suivant, decos) => {
          if (suivant.type !== node.type) return false;
          afficher(suivant, decos);
          return true;
        },
      };
    };
  },
});

export default Mention;
