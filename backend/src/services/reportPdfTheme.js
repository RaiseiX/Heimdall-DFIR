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

const GEO_DEFAUT = { PW, PH, MX, ML: MX, MR: MX, CW, TOP, BOTTOM };

function geoDe(doc) {
  const g = doc && doc.heimdallGeo;
  if (!g) return GEO_DEFAUT;
  return { PW: g.PW, PH: g.PH, MX: g.ML, ML: g.ML, MR: g.MR, CW: g.CW, TOP: g.TOP, BOTTOM: g.BOTTOM };
}

function ensure(doc, h) {
  const g = geoDe(doc);
  if (doc.y + h > g.BOTTOM) { doc.addPage(); doc.y = g.TOP; }
}

module.exports = {
  PW, PH, MX, CW, TOP, BOTTOM,
  INK, SUB, FAINT, HAIR, PANEL, PAPER, COVER, COVER2,
  F, FB, FI, FBI, FM, FMB,
  ensure, geoDe,
};
