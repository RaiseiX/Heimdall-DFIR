import { Extension } from '@tiptap/core';
import { Plugin, PluginKey } from '@tiptap/pm/state';
import { ErreurImage, televerserImage } from './imageEnvoi';

const FICHIERS_MAX = 10;
const cle = new PluginKey('collageImage');

function imagesDe(liste) {
  return Array.from(liste || []).filter((f) => f && typeof f.type === 'string' && f.type.toLowerCase().startsWith('image/')).slice(0, FICHIERS_MAX);
}

async function deposerFichiers(editor, options, fichiers) {
  const liste = Array.from(fichiers || []).slice(0, FICHIERS_MAX);
  for (const fichier of liste) {
    if (!editor || editor.isDestroyed) return;
    try {
      if (!options.caseId) throw new ErreurImage('dossier');
      if (options.surMessage) options.surMessage({ envoi: true });
      const reponse = await televerserImage(options.caseId, fichier);
      if (editor.isDestroyed) return;
      editor.commands.insererImage({ sha256: reponse.sha256 });
      if (options.surMessage) options.surMessage({ envoi: false, insere: true });
    } catch (e) {
      if (editor.isDestroyed) return;
      if (options.surMessage) options.surMessage({ envoi: false });
      if (options.surErreur) options.surErreur(e instanceof ErreurImage ? e : new ErreurImage('echec'));
    }
  }
}

export const CollageImage = Extension.create({
  name: 'collageImage',

  addOptions() {
    return { caseId: null, surErreur: null, surMessage: null };
  },

  addStorage() {
    return { deposer: null };
  },

  addProseMirrorPlugins() {
    this.storage.deposer = (fichiers) => deposerFichiers(this.editor, this.options, fichiers);
    const intercepter = (view, event, source) => {
      if (!view.editable) return false;
      const images = imagesDe(source && source.files);
      if (images.length === 0) return false;
      event.preventDefault();
      deposerFichiers(this.editor, this.options, images);
      return true;
    };
    return [
      new Plugin({
        key: cle,
        props: {
          handlePaste: (view, event) => intercepter(view, event, event.clipboardData),
          handleDrop: (view, event, slice, moved) => {
            if (moved) return false;
            const pris = intercepter(view, event, event.dataTransfer);
            if (pris && typeof view.posAtCoords === 'function') {
              const cible = view.posAtCoords({ left: event.clientX, top: event.clientY });
              if (cible && typeof cible.pos === 'number') {
                try { this.editor.commands.setTextSelection(cible.pos); } catch { void 0; }
              }
            }
            return pris;
          },
        },
      }),
    ];
  },
});

export default CollageImage;
