import { TONES } from './calloutTones.js';
import { Node } from '@tiptap/core';
import { Plugin, PluginKey, TextSelection } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';
import { blockInsertionPoint } from './restrictedPassage.js';
import { TITLE_MAX, cleanTitle } from './label.js';

export const CALLOUT_NODE = 'callout';
export { TONES };
const toneOf = (value) => (TONES.includes(value) ? value : TONES[0]);
const pluginKey = new PluginKey('callout');
let count = 0;

function element(tag, className, attributes = {}) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  Object.entries(attributes).forEach(([name, value]) => node.setAttribute(name, value));
  return node;
}

function unwrap(editor, pos) {
  const { state, view } = editor;
  const node = state.doc.nodeAt(pos);
  const { paragraph } = state.schema.nodes;
  const title = node.attrs.title.trim();
  const heading = title ? [paragraph.create(null, state.schema.text(title))] : [];
  const tr = state.tr.replaceWith(pos, pos + node.nodeSize, [...heading, ...node.content.content]);
  view.dispatch(tr.setSelection(TextSelection.near(tr.doc.resolve(pos))).scrollIntoView());
  view.focus();
}

function remove(editor, pos) {
  const { state, view } = editor;
  const node = state.doc.nodeAt(pos);
  const alone = state.doc.resolve(pos).parent.childCount === 1;
  const end = pos + node.nodeSize;
  const tr = alone ? state.tr.replaceWith(pos, end, state.schema.nodes.paragraph.create()) : state.tr.delete(pos, end);
  view.dispatch(tr.setSelection(TextSelection.near(tr.doc.resolve(Math.min(pos, tr.doc.content.size)))));
  view.focus();
}

function nodeView(options) {
  return ({ node: initial, editor, getPos, decorations }) => {
    let node = initial;
    let reason = '';
    count += 1;
    const texts = options.texts();
    const dom = element('div', 'fl-callout', { 'data-callout-frame': '', role: 'group' });
    const header = element('div', 'fl-callout-header', { contenteditable: 'false' });
    const title = element('input', 'fl-callout-title', { type: 'text', maxlength: TITLE_MAX, 'data-callout-title': '', placeholder: texts.title, 'aria-label': texts.title });
    const button = (action) => {
      const b = element('button', 'fl-redac-action', { type: 'button', 'data-callout-action': action });
      b.textContent = texts[action];
      return b;
    };
    const customize = button('customize');
    const unwrapButton = button('unwrap');
    const deleteButton = button('delete');
    const panel = element('div', 'fl-callout-options', { 'data-callout-options': '', contenteditable: 'false', role: 'group', 'aria-label': texts.customize });
    panel.hidden = true;
    const radios = TONES.map((tone) => {
      const label = element('label', 'fl-callout-tone', { 'data-tone': tone });
      const radio = element('input', '', { type: 'radio', name: `callout-${count}`, value: tone });
      const swatch = element('span', 'fl-callout-swatch', { 'aria-hidden': 'true' });
      label.append(radio, swatch, texts.tones[tone]);
      panel.append(label);
      radio.addEventListener('change', () => { if (radio.checked) write({ tone }); });
      return radio;
    });
    const contentDOM = element('div', 'fl-callout-content');
    header.append(title, customize);
    panel.append(unwrapButton, deleteButton);
    dom.append(header, contentDOM, panel);

    function write(attributes) {
      if (reason) return;
      const pos = getPos();
      const current = editor.state.doc.nodeAt(pos);
      if (!current || Object.entries(attributes).every(([name, value]) => current.attrs[name] === value)) return;
      editor.view.dispatch(editor.state.tr.setNodeMarkup(pos, undefined, { ...current.attrs, ...attributes }));
    }

    const toggle = (open) => {
      panel.hidden = !open;
      customize.textContent = open ? texts.close : texts.customize;
      customize.setAttribute('aria-expanded', open ? 'true' : 'false');
    };

    const render = (decos) => {
      reason = (decos || []).map((d) => d.spec?.calloutReason).find(Boolean) || '';
      dom.dataset.tone = toneOf(node.attrs.tone);
      dom.setAttribute('aria-label', node.attrs.title || texts.untitled);
      if (document.activeElement !== title) title.value = node.attrs.title;
      title.readOnly = Boolean(reason);
      customize.setAttribute('aria-disabled', reason ? 'true' : 'false');
      customize.title = reason ? texts[reason] || '' : '';
      radios.forEach((radio) => { radio.checked = radio.value === toneOf(node.attrs.tone); });
      if (reason) toggle(false);
    };

    toggle(false);
    render(decorations);
    const act = (action) => (event) => {
      event.preventDefault();
      if (!reason) action();
    };
    customize.addEventListener('click', act(() => toggle(panel.hidden)));
    unwrapButton.addEventListener('click', act(() => unwrap(editor, getPos())));
    deleteButton.addEventListener('click', act(() => remove(editor, getPos())));
    title.addEventListener('change', () => write({ title: cleanTitle(title.value) }));
    title.addEventListener('blur', () => { title.value = node.attrs.title; });
    title.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== 'Escape') return;
      event.preventDefault();
      event.stopPropagation();
      if (event.key === 'Escape') title.value = node.attrs.title;
      else write({ title: cleanTitle(title.value) });
      editor.chain().focus(getPos() + 2).run();
    });

    return {
      dom,
      contentDOM,
      update: (next, decos) => {
        if (next.type !== node.type) return false;
        node = next;
        render(decos);
        return true;
      },
      stopEvent: (event) => header.contains(event.target) || panel.contains(event.target),
      ignoreMutation: (mutation) => mutation.type !== 'selection' && !contentDOM.contains(mutation.target),
    };
  };
}

export const Callout = Node.create({
  name: CALLOUT_NODE,
  content: '(paragraph|heading|bulletList|orderedList|taskList|blockquote|codeBlock|table|image|blocSource|blocAnalyse)+',
  isolating: true,
  defining: true,
  selectable: false,

  addOptions() {
    return {
      context: () => ({ reviewer: false }),
      texts: () => ({ title: 'title', untitled: 'untitled', customize: 'customize', close: 'close', unwrap: 'unwrap', delete: 'delete', reviewer: '', unavailable: '', tones: Object.fromEntries(TONES.map((t) => [t, t])) }),
    };
  },

  addAttributes() {
    return {
      title: { default: '', parseHTML: (e) => cleanTitle(e.getAttribute('data-title')), renderHTML: (a) => ({ 'data-title': a.title }) },
      tone: { default: TONES[0], parseHTML: (e) => toneOf(e.getAttribute('data-tone')), renderHTML: (a) => ({ 'data-tone': toneOf(a.tone) }) },
    };
  },

  parseHTML() {
    return [{ tag: 'div[data-callout]' }];
  },

  renderHTML({ HTMLAttributes }) {
    return ['div', { 'data-callout': '', ...HTMLAttributes }, 0];
  },

  addNodeView() {
    return nodeView(this.options);
  },

  addCommands() {
    return {
      insertCallout: ({ title = '', tone = TONES[0], text = '' } = {}) => ({ state, tr, dispatch }) => {
        if (this.options.context().reviewer) return false;
        const { paragraph, callout } = state.schema.nodes;
        const lines = String(text || '').split('\n').map((line) => paragraph.create(null, line ? state.schema.text(line) : null));
        const { pos, end } = blockInsertionPoint(state.selection.$to);
        const node = callout.create({ title: cleanTitle(title), tone: toneOf(tone) }, lines);
        if (dispatch) {
          tr.insert(pos, pos >= end ? [node, paragraph.create()] : [node]);
          tr.setSelection(TextSelection.near(tr.doc.resolve(pos + 2)));
          dispatch(tr.scrollIntoView());
        }
        return true;
      },
    };
  },

  addProseMirrorPlugins() {
    const { editor, options } = this;
    return [new Plugin({
      key: pluginKey,
      props: {
        decorations(state) {
          const reason = options.context().reviewer ? 'reviewer' : !editor.isEditable ? 'unavailable' : '';
          const list = [];
          state.doc.descendants((node, pos) => {
            if (node.type.name === CALLOUT_NODE) list.push(Decoration.node(pos, pos + node.nodeSize, {}, { calloutReason: reason }));
            return node.type.name === 'restrictedPassage';
          });
          return list.length ? DecorationSet.create(state.doc, list) : null;
        },
      },
    })];
  },
});

export default Callout;
