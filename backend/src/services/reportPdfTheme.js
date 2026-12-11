'use strict';

const PW = 595.28, PH = 841.89;
const MX = 48;
const CW = PW - MX * 2;
const TOP = 84;
const BOTTOM = 798;

const INK = '#16181D', SUB = '#5B6470', FAINT = '#9AA3AF', HAIR = '#E5E8EC';
const PANEL = '#F6F7F9', PAPER = '#FFFFFF', COVER = '#14151A', COVER2 = '#1E2027';

const F = 'Helvetica', FB = 'Helvetica-Bold', FI = 'Helvetica-Oblique', FBI = 'Helvetica-BoldOblique';
const FM = 'Courier', FMB = 'Courier-Bold';

function ensure(doc, h) {
  if (doc.y + h > BOTTOM) { doc.addPage(); doc.y = TOP; }
}

module.exports = {
  PW, PH, MX, CW, TOP, BOTTOM,
  INK, SUB, FAINT, HAIR, PANEL, PAPER, COVER, COVER2,
  F, FB, FI, FBI, FM, FMB,
  ensure,
};
