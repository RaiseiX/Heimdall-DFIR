const RECT_NUL = { top: 0, bottom: 0, left: 0, width: 0 };

export function rectDe(editor, from, to) {
  try {
    const a = editor.view.coordsAtPos(from);
    const b = editor.view.coordsAtPos(to);
    return { top: Math.min(a.top, b.top), bottom: Math.max(a.bottom, b.bottom), left: a.left, width: Math.max(0, b.right - a.left) };
  } catch {
    return RECT_NUL;
  }
}
