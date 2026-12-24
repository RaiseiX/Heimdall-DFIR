import { Node } from '@tiptap/core';
import { Fragment, Slice } from '@tiptap/pm/model';
import { Plugin, PluginKey, TextSelection } from '@tiptap/pm/state';
import { Decoration, DecorationSet } from '@tiptap/pm/view';
import { ySyncPluginKey, yUndoPluginKey } from '@tiptap/y-tiptap';
import { AUDIENCES, combineRestrictions, covers, serializeAudiences, isTlpLevel, restrictionLabel } from './restriction.js';
import { NOTES_MAX, compterNotes } from './noteBasPage.js';
import { NOM_SUGGESTION } from './suggestionRapport.js';

export { AUDIENCES, combineRestrictions, covers, serializeAudiences };

export const PASSAGE_NODE = 'restrictedPassage';
const META_EXPLICIT = 'explicitRestriction';
const META_REFRESH = 'restrictedPassageRefresh';
const pluginKey = new PluginKey('restrictedPassage');

// Server per-update limits: wrapping re-creates the nodes, so every one of them is counted again.
const EXCEPTIONS_MAX = 25;
const OBJECTS_MAX = 50;
const MENTIONS_MAX = 200;
const SIZE_MAX = 400000;
// The server rejects a re-created source block older than 120 s; the margin covers transit.
const BLOCK_MAX_AGE_MS = 100000;

const isPassage = (node) => Boolean(node) && node.type.name === PASSAGE_NODE;
const attrsOf = (node) => ({ audiences: node.attrs.audiences || null, tlp: node.attrs.tlp || null });

function passageAt($pos) {
  if ($pos.depth < 1 || !isPassage($pos.node(1))) return null;
  return { node: $pos.node(1), pos: $pos.before(1) };
}

export function blockInsertionPoint($to) {
  if ($to.depth === 0) return { pos: $to.pos, end: $to.parent.content.size };
  if (isPassage($to.node(1))) return { pos: $to.depth === 1 ? $to.pos : $to.after(2), end: $to.end(1) };
  return { pos: $to.after(1), end: $to.node(0).content.size };
}

function topRange(state) {
  const { doc, selection } = state;
  const { $from, $to, from, to } = selection;
  const starts = [];
  doc.forEach((_, pos) => starts.push(pos));
  const i = Math.min($from.index(0), doc.childCount - 1);
  let j = $to.index(0);
  if ($to.depth === 0 && to > from) j -= 1;
  else if (j > i && $to.parentOffset === 0 && to - starts[j] <= $to.depth) j -= 1;
  j = Math.max(i, Math.min(j, doc.childCount - 1));
  const blocks = [];
  for (let n = i; n <= j; n += 1) blocks.push(doc.child(n));
  return { from: starts[i], to: starts[j] + doc.child(j).nodeSize, blocks };
}

export function restrictionState(state) {
  const passages = topRange(state).blocks.filter(isPassage).map(attrsOf);
  if (passages.length === 0) return { existing: false, multiple: false, attrs: { audiences: null, tlp: null }, empty: false };
  const { empty, ...attrs } = passages.reduce(combineRestrictions);
  return { existing: true, multiple: passages.length > 1, attrs, empty: Boolean(empty) };
}

const contextOf = (editor) => editor.storage.restrictedPassage.context();

function markOf(node, name) {
  return node.marks.find((m) => m.type.name === name) || null;
}

function rejectionFor(nodes, editor) {
  const { userId } = contextOf(editor);
  const me = String(userId || '').toLowerCase();
  const counts = { mention: 0, image: 0, blocSource: 0, blocAnalyse: 0, footnote: 0, exception: 0, source: 0 };
  let foreign = false;
  const visit = (node) => {
    if (node.type.name in counts) counts[node.type.name] += 1;
    if (node.isText) {
      if (markOf(node, 'neutralisation')) counts.exception += 1;
      if (markOf(node, 'source')) counts.source += 1;
      const suggestion = markOf(node, NOM_SUGGESTION);
      if (suggestion && (!me || String(suggestion.attrs.auteur || '').toLowerCase() !== me)) foreign = true;
    }
    node.forEach(visit);
  };
  nodes.forEach(visit);
  if (foreign) return 'foreign_suggestion';
  if (counts.exception > EXCEPTIONS_MAX) return 'exceptions';
  if (counts.mention > MENTIONS_MAX || counts.source > OBJECTS_MAX
    || ['image', 'blocSource', 'blocAnalyse', 'footnote'].some((c) => counts[c] > OBJECTS_MAX)
    || JSON.stringify(nodes.map((n) => n.toJSON())).length > SIZE_MAX) return 'too_large';
  if (counts.footnote > 0) {
    const collab = editor.extensionManager.extensions.find((e) => e.name === 'collaboration');
    const doc = collab && collab.options.document;
    let total = 0;
    if (doc) doc.share.forEach((_, name) => { if (name.startsWith('riche:')) total += compterNotes(doc.getXmlFragment(name)); });
    if (total + counts.footnote > NOTES_MAX) return 'too_large';
  }
  return null;
}

// Isolates the undo step so that undoing earlier typing cannot also drop the restriction.
function dispatchExplicit(editor, tr) {
  const stopCapturing = () => {
    const history = yUndoPluginKey.getState(editor.state);
    if (history && history.undoManager) history.undoManager.stopCapturing();
  };
  stopCapturing();
  editor.view.dispatch(tr.setMeta(META_EXPLICIT, true).scrollIntoView());
  stopCapturing();
}

const unwrapped = (blocks) => blocks.flatMap((b) => (isPassage(b) ? b.content.content : [b]));

export function restrictSelection(editor, { audiences = AUDIENCES, tlp = null } = {}) {
  if (!editor || editor.isDestroyed || !editor.isEditable) return { ok: false, reason: 'unavailable' };
  if (contextOf(editor).reviewer) return { ok: false, reason: 'reviewer' };
  if (!audiences.some((p) => AUDIENCES.includes(p))) return { ok: false, reason: 'no_audience' };
  const attrs = { audiences: serializeAudiences(audiences), tlp: isTlpLevel(tlp) ? tlp : null };
  if (!attrs.audiences && !attrs.tlp) return { ok: false, reason: 'no_effect' };
  const { state } = editor;
  const { from, to, blocks } = topRange(state);
  const tr = state.tr;
  if (blocks.length === 1 && isPassage(blocks[0])) {
    tr.setNodeMarkup(from, undefined, attrs);
    tr.setSelection(state.selection.map(tr.doc, tr.mapping));
  } else {
    const content = unwrapped(blocks);
    const reason = rejectionFor(content, editor);
    if (reason) return { ok: false, reason };
    tr.replaceWith(from, to, state.schema.nodes[PASSAGE_NODE].create(attrs, content));
    tr.setSelection(TextSelection.near(tr.doc.resolve(from + 1)));
  }
  dispatchExplicit(editor, tr);
  return { ok: true };
}

export function liftRestriction(editor, position = null) {
  if (!editor || editor.isDestroyed || !editor.isEditable) return { ok: false, reason: 'unavailable' };
  if (contextOf(editor).reviewer) return { ok: false, reason: 'reviewer' };
  const { state } = editor;
  let targets;
  if (position !== null) {
    const node = state.doc.nodeAt(position);
    targets = isPassage(node) ? [{ node, pos: position }] : [];
  } else {
    const { from, blocks } = topRange(state);
    let pos = from;
    targets = [];
    blocks.forEach((node) => {
      if (isPassage(node)) targets.push({ node, pos });
      pos += node.nodeSize;
    });
  }
  if (targets.length === 0) return { ok: false, reason: 'unavailable' };
  const reason = rejectionFor(targets.flatMap((c) => c.node.content.content), editor);
  if (reason) return { ok: false, reason };
  const tr = state.tr;
  [...targets].reverse().forEach(({ node, pos }) => tr.replaceWith(pos, pos + node.nodeSize, node.content));
  tr.setSelection(TextSelection.near(tr.doc.resolve(targets[0].pos)));
  dispatchExplicit(editor, tr);
  return { ok: true };
}

export function refreshPassages(editor) {
  if (!editor || editor.isDestroyed) return;
  editor.view.dispatch(editor.state.tr.setMeta(META_REFRESH, true).setMeta('addToHistory', false));
}

function keepsRestrictions(before, tr) {
  let kept = true;
  before.forEach((node, pos) => {
    if (!kept || !isPassage(node)) return;
    const required = attrsOf(node);
    const protectedAt = (position) => {
      const passage = passageAt(tr.doc.resolve(position));
      return Boolean(passage) && covers(attrsOf(passage.node), required);
    };
    node.descendants((leaf, offset) => {
      if (!kept || !(leaf.isText || leaf.isLeaf)) return !kept ? false : true;
      const a = pos + 1 + offset;
      const start = tr.mapping.map(a, 1);
      const end = tr.mapping.map(a + leaf.nodeSize, -1);
      if (end > start && !(protectedAt(start) && protectedAt(end - 1))) kept = false;
      return false;
    });
  });
  return kept;
}

const isRemote = (tr) => Boolean(tr.getMeta(ySyncPluginKey)?.isChangeOrigin);

function isAtPassageEdge($pos, direction) {
  for (let d = $pos.depth - 1; d >= 1; d -= 1) {
    if (direction < 0 ? $pos.index(d) !== 0 : $pos.index(d) !== $pos.node(d).childCount - 1) return false;
  }
  return true;
}

function handleEdgeKey(view, direction, notify) {
  const { state } = view;
  const { selection } = state;
  if (!selection.empty) return false;
  const { $from } = selection;
  if (!$from.parent.isTextblock || $from.depth < 1) return false;
  if (direction < 0 ? $from.parentOffset !== 0 : $from.parentOffset !== $from.parent.content.size) return false;
  const passage = passageAt($from);
  if (passage) {
    if (!isAtPassageEdge($from, direction)) return false;
    // Lifting a list item or a quote stays inside the passage and is covered by the transaction guard.
    if (direction < 0 && $from.depth > 2) return false;
    if (passage.node.childCount === 1 && passage.node.textContent === '' && $from.depth === 2 && $from.parent.content.size === 0) {
      view.dispatch(state.tr.delete(passage.pos, passage.pos + passage.node.nodeSize));
    }
    return true;
  }
  if ($from.depth !== 1) return false;
  const index = $from.index(0);
  const neighbour = state.doc.maybeChild(index + direction);
  if (!isPassage(neighbour)) return false;
  if ($from.parent.content.size === 0) {
    const tr = state.tr.delete($from.before(1), $from.after(1));
    tr.setSelection(TextSelection.near(tr.doc.resolve(tr.mapping.map($from.before(1))), direction));
    view.dispatch(tr.scrollIntoView());
  } else notify('merge');
  return true;
}

function exitPassage(view, notify) {
  const { state } = view;
  const { selection } = state;
  const { $from } = selection;
  const passage = passageAt($from);
  if (!selection.empty || !passage || $from.depth !== 2 || $from.parent.type.name !== 'paragraph') return false;
  if ($from.parent.content.size !== 0 || passage.node.childCount < 2 || $from.index(1) !== passage.node.childCount - 1) return false;
  const tr = state.tr.delete($from.before(2), $from.after(2));
  const after = tr.mapping.map(passage.pos + passage.node.nodeSize);
  tr.insert(after, state.schema.nodes.paragraph.create());
  tr.setSelection(TextSelection.create(tr.doc, after + 1));
  view.dispatch(tr.scrollIntoView());
  notify('exited');
  return true;
}

function restrictionsFromHtml(html) {
  if (!html || !html.includes('data-restricted-passage')) return [];
  const doc = new DOMParser().parseFromString(html, 'text/html');
  return Array.from(doc.querySelectorAll('[data-restricted-passage]'), readElement).filter(Boolean);
}

function readElement(element) {
  const audiences = serializeAudiences((element.getAttribute('data-audiences') || '').split('+'));
  const level = element.getAttribute('data-tlp');
  const tlp = isTlpLevel(level) ? level : null;
  return audiences || tlp ? { audiences, tlp } : null;
}

function toBlocks(schema, fragment) {
  const nodes = fragment.content;
  if (nodes.length === 0) return [];
  if (nodes[0].isInline) return [schema.nodes.paragraph.create(null, fragment)];
  const parents = { listItem: 'bulletList', taskItem: 'taskList', tableRow: 'table' };
  const name = parents[nodes[0].type.name];
  return name ? [schema.nodes[name].create(null, fragment)] : nodes;
}

function hasStaleBlock(slice) {
  let stale = false;
  slice.content.descendants((node) => {
    if (node.type.name === 'blocSource' && !(Math.abs(Date.now() - Date.parse(node.attrs.figeLe)) <= BLOCK_MAX_AGE_MS)) stale = true;
    return !stale;
  });
  return stale;
}

function restrictionsOf(slice, data) {
  const found = slice.content.content.filter(isPassage).map(attrsOf);
  if (found.length) return { found, wrapper: null };
  const html = restrictionsFromHtml(data && data.getData ? data.getData('text/html') : '');
  if (!html.length) return { found: [], wrapper: null };
  const { empty, ...strictest } = html.reduce(combineRestrictions);
  return { found: html, wrapper: empty ? { empty } : strictest };
}

function openSlice(nodes) {
  const fragment = Fragment.from(nodes);
  return new Slice(fragment, fragment.firstChild?.isTextblock ? 1 : 0, fragment.lastChild?.isTextblock ? 1 : 0);
}

// Pasted content must never be joined to a less restricted neighbour.
function insertAtRoot(tr, nodes) {
  const $pos = tr.selection.$from;
  const target = passageAt($pos);
  const depth = target ? 2 : 1;
  let pos = $pos.pos;
  if ($pos.depth >= depth) {
    const start = $pos.before(depth);
    const end = $pos.after(depth);
    const block = $pos.node(depth);
    const first = $pos.index(depth - 1) === 0;
    const last = $pos.index(depth - 1) === $pos.node(depth - 1).childCount - 1;
    const plain = block.isTextblock && $pos.depth === depth;
    if (!target && plain && block.content.size === 0) {
      tr.replaceWith(start, end, nodes);
      return start;
    }
    if (plain && $pos.parentOffset > 0 && $pos.parentOffset < block.content.size) {
      tr.split($pos.pos, depth);
      pos = $pos.pos + depth;
    } else {
      const ahead = plain && $pos.parentOffset === 0;
      pos = ahead ? start : end;
      if (target) {
        if (ahead && first) pos = target.pos;
        else if (!ahead && last) pos = target.pos + target.node.nodeSize;
        else {
          tr.split(pos, 1);
          pos += 1;
        }
      }
    }
  }
  tr.insert(pos, nodes);
  return pos;
}

function placeRestricted(view, tr, slice, restrictions, context, notify) {
  const { schema } = view.state;
  const target = passageAt(tr.selection.$from);
  const sources = restrictions.wrapper ? [restrictions.wrapper] : restrictions.found;
  const incompatible = () => { notify('incompatible'); return false; };
  if (restrictions.wrapper?.empty) return incompatible();
  if (target && sources.every((r) => covers(attrsOf(target.node), r))) {
    const free = unwrapped(slice.content.content);
    tr.replaceSelection(slice.content.content.some(isPassage) ? openSlice(free) : slice);
    return true;
  }
  if (context.reviewer) {
    notify('reviewer_paste');
    return false;
  }
  tr.deleteSelection();
  const destination = passageAt(tr.selection.$from);
  const blocks = restrictions.wrapper
    ? [schema.nodes[PASSAGE_NODE].create(restrictions.wrapper, unwrapped(toBlocks(schema, slice.content)))]
    : toBlocks(schema, slice.content);
  const nodes = [];
  for (const block of blocks) {
    if (!destination) nodes.push(block);
    else if (!isPassage(block)) nodes.push(schema.nodes[PASSAGE_NODE].create(destination.node.attrs, block));
    else {
      const { empty, ...attrs } = combineRestrictions(attrsOf(destination.node), attrsOf(block));
      if (empty) return incompatible();
      nodes.push(schema.nodes[PASSAGE_NODE].create(attrs, block.content));
    }
  }
  const pos = insertAtRoot(tr, nodes);
  const after = pos + nodes.reduce((n, b) => n + b.nodeSize, 0);
  tr.setSelection(TextSelection.near(tr.doc.resolve(Math.min(after, tr.doc.content.size)), -1));
  return true;
}

function announcePaste(restrictions, notify) {
  if (restrictions.found.length) notify('pasted_restricted');
}

function closePassages(slice) {
  const { firstChild, lastChild } = slice.content;
  return new Slice(slice.content, isPassage(firstChild) ? 0 : slice.openStart, isPassage(lastChild) ? 0 : slice.openEnd);
}

export function restrictCopy(slice, view) {
  if (slice.content.content.some(isPassage)) return closePassages(slice);
  const { state } = view;
  let passage = null;
  const single = slice.content.childCount === 1 && slice.content.firstChild.isAtom ? slice.content.firstChild : null;
  let located = false;
  if (single && !single.isText) {
    state.doc.descendants((node, pos) => {
      if (node !== single) return !located;
      located = true;
      passage = passageAt(state.doc.resolve(pos));
      return false;
    });
  }
  if (!located) passage = passageAt(state.selection.$from);
  if (!passage) return slice;
  const content = toBlocks(state.schema, slice.content);
  return new Slice(Fragment.from(state.schema.nodes[PASSAGE_NODE].create(passage.node.attrs, content)), 0, 0);
}

function plugin(editor, options) {
  const notify = (code) => options.notify(code);
  const paste = (view, event, slice) => {
    if (!view.editable || !slice) return false;
    const restrictions = restrictionsOf(slice, event?.clipboardData);
    if (hasStaleBlock(slice)) {
      notify('stale_block');
      return true;
    }
    if (!restrictions.found.length) return false;
    const tr = view.state.tr;
    if (placeRestricted(view, tr, slice, restrictions, options.context(), notify)) {
      view.dispatch(tr.setMeta('paste', true).setMeta('uiEvent', 'paste').scrollIntoView());
      announcePaste(restrictions, notify);
    }
    return true;
  };
  const drop = (view, event, slice, moved) => {
    if (!view.editable || !slice) return false;
    const restrictions = restrictionsOf(slice, event.dataTransfer);
    if (!moved && hasStaleBlock(slice)) {
      event.preventDefault();
      notify('stale_block');
      return true;
    }
    if (!restrictions.found.length) return false;
    event.preventDefault();
    const point = view.posAtCoords({ left: event.clientX, top: event.clientY });
    if (!point) return true;
    const tr = view.state.tr;
    let pos = point.pos;
    if (moved) {
      const origin = view.dragging?.node || view.state.selection;
      if (pos >= origin.from && pos <= origin.to) return true;
      tr.delete(origin.from, origin.to);
      pos = tr.mapping.map(pos);
    }
    tr.setSelection(TextSelection.near(tr.doc.resolve(pos)));
    if (placeRestricted(view, tr, slice, restrictions, options.context(), notify)) {
      view.dispatch(tr.setMeta('uiEvent', 'drop').scrollIntoView());
      announcePaste(restrictions, notify);
    }
    return true;
  };
  const touchesPassage = (view) => {
    const { from, to } = view.state.selection;
    let touched = Boolean(passageAt(view.state.selection.$from));
    view.state.doc.nodesBetween(from, to, (node) => {
      if (isPassage(node)) touched = true;
      return !touched;
    });
    return touched;
  };
  const cut = (view, event) => {
    if (!view.editable || view.state.selection.empty || !event.clipboardData) return false;
    const content = view.state.selection.content();
    if (!hasStaleBlock(content)) {
      if (touchesPassage(view)) notify('restricted_copy');
      return false;
    }
    // The server would reject both pasting and undoing this block, so cutting it would lose it.
    const { dom, text } = view.serializeForClipboard(content);
    event.preventDefault();
    event.clipboardData.clearData();
    event.clipboardData.setData('text/html', dom.innerHTML);
    event.clipboardData.setData('text/plain', text);
    notify('stale_block_cut');
    return true;
  };
  const crossesBoundary = (state) => !keepsRestrictions(state.doc, state.tr.deleteSelection());

  return new Plugin({
    key: pluginKey,
    filterTransaction(tr, state) {
      if (!tr.docChanged || isRemote(tr) || tr.getMeta(META_EXPLICIT)) return true;
      if (keepsRestrictions(state.doc, tr)) return true;
      notify('boundary');
      return false;
    },
    props: {
      decorations(state) {
        const context = options.context();
        const reason = context.reviewer ? 'reviewer' : !editor.isEditable ? 'unavailable' : '';
        const list = [];
        state.doc.forEach((node, pos) => {
          if (isPassage(node)) list.push(Decoration.node(pos, pos + node.nodeSize, {}, { reason }));
        });
        return list.length ? DecorationSet.create(state.doc, list) : null;
      },
      transformCopied: restrictCopy,
      handlePaste: paste,
      handleDrop: drop,
      handleDOMEvents: {
        copy: (view) => {
          if (!view.state.selection.empty && touchesPassage(view)) notify('restricted_copy');
          return false;
        },
        cut,
      },
      handleKeyDown(view, event) {
        if (!view.editable) return false;
        const erase = event.key === 'Backspace' ? -1 : event.key === 'Delete' ? 1 : 0;
        const typing = event.key === 'Enter' || (event.key.length === 1 && !event.ctrlKey && !event.metaKey);
        if ((erase || typing) && !view.state.selection.empty && crossesBoundary(view.state)) {
          event.preventDefault();
          notify('boundary');
          return true;
        }
        if (erase) return handleEdgeKey(view, erase, notify);
        if (event.key === 'Enter' && !event.shiftKey && !event.ctrlKey && !event.metaKey) return exitPassage(view, notify);
        return false;
      },
    },
  });
}

function nodeView(options) {
  return ({ node, editor, getPos, decorations }) => {
    const dom = document.createElement('div');
    dom.className = 'fl-restricted-passage';
    dom.setAttribute('role', 'group');
    const header = document.createElement('div');
    header.className = 'fl-restricted-passage-header';
    header.contentEditable = 'false';
    const label = document.createElement('span');
    label.className = 'fl-restricted-passage-label';
    const button = (action) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'fl-redac-action';
      b.setAttribute('data-passage-action', action);
      return b;
    };
    const edit = button('edit');
    const lift = button('lift');
    const contentDOM = document.createElement('div');
    header.append(label, edit, lift);
    dom.append(header, contentDOM);
    let reason = '';
    const render = (node, decos) => {
      reason = (decos || []).map((d) => d.spec?.reason).find(Boolean) || '';
      const texts = options.texts(attrsOf(node), reason);
      label.textContent = texts.label;
      dom.setAttribute('aria-label', texts.label);
      edit.textContent = texts.edit;
      lift.textContent = texts.lift;
      [edit, lift].forEach((b) => {
        b.setAttribute('aria-disabled', reason ? 'true' : 'false');
        b.title = texts.reason;
      });
    };
    render(node, decorations);
    const act = (action) => (event) => {
      event.preventDefault();
      if (reason) {
        options.notify(reason);
        return;
      }
      const pos = getPos();
      if (action === 'edit') {
        editor.commands.setTextSelection(TextSelection.near(editor.state.doc.resolve(pos + 1)).from);
        options.openDialog({ editor, anchor: edit });
      } else {
        const result = liftRestriction(editor, pos);
        options.notify(result.ok ? 'lifted' : result.reason);
        if (result.ok) editor.view.focus();
      }
    };
    edit.addEventListener('click', act('edit'));
    lift.addEventListener('click', act('lift'));
    return {
      dom,
      contentDOM,
      update: (next, decos) => {
        if (next.type !== node.type) return false;
        render(next, decos);
        return true;
      },
      stopEvent: (event) => header.contains(event.target),
      ignoreMutation: (mutation) => mutation.type !== 'selection' && !contentDOM.contains(mutation.target),
    };
  };
}

export const RestrictedPassage = Node.create({
  name: PASSAGE_NODE,
  priority: 1000,
  content: '(paragraph|heading|bulletList|orderedList|taskList|blockquote|codeBlock|table|pageBreak|image|blocSource|blocAnalyse|callout)+',
  isolating: true,
  defining: true,
  selectable: false,

  addOptions() {
    return {
      context: () => ({ reviewer: false, userId: '' }),
      notify: () => {},
      openDialog: () => {},
      texts: (attrs) => ({ label: restrictionLabel((k) => k.split('.').pop(), attrs), edit: 'edit', lift: 'lift', reason: '' }),
    };
  },

  addStorage() {
    return { context: () => ({ reviewer: false, userId: '' }), openDialog: () => {} };
  },

  onBeforeCreate() {
    this.storage.context = this.options.context;
    this.storage.openDialog = this.options.openDialog;
  },

  addAttributes() {
    const attribute = () => ({ default: null, renderHTML: () => ({}), parseHTML: () => null });
    return { audiences: attribute(), tlp: attribute() };
  },

  parseHTML() {
    return [{ tag: 'div[data-restricted-passage]', getAttrs: (element) => readElement(element) || false }];
  },

  renderHTML({ node }) {
    const output = { 'data-restricted-passage': '' };
    if (node.attrs.audiences) output['data-audiences'] = node.attrs.audiences;
    if (node.attrs.tlp) output['data-tlp'] = node.attrs.tlp;
    return ['div', output, 0];
  },

  addNodeView() {
    return nodeView(this.options);
  },

  addProseMirrorPlugins() {
    return [plugin(this.editor, this.options)];
  },
});

export default RestrictedPassage;
