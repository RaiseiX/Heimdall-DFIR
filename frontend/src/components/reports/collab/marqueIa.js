import { Mark, mergeAttributes } from '@tiptap/core';

export const MarqueIa = Mark.create({
  name: 'ia',
  inclusive: false,
  excludes: '',
  addAttributes() {
    return {
      modele: {
        default: null,
        parseHTML: (element) => element.getAttribute('data-ia') || null,
        renderHTML: () => ({}),
      },
    };
  },
  parseHTML() {
    return [
      {
        tag: 'span[data-ia]',
        getAttrs: (element) => ({ modele: element.getAttribute('data-ia') || null }),
      },
    ];
  },
  renderHTML({ mark, HTMLAttributes }) {
    return [
      'span',
      mergeAttributes(HTMLAttributes, {
        class: 'fl-ia-non-validee',
        'data-ia': mark.attrs.modele || '',
      }),
      0,
    ];
  },
});

export default MarqueIa;
