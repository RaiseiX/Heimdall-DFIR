const PDFDocument = require('pdfkit');
const { texteVersBlocs } = require('./reportRichText');
const { geometrie } = require('./reportGeometrie');
const { estPersonnalise } = require('./reportRenduModele');
const { lireLogos } = require('./reportTemplateAssets');
const { resoudreStyle, styleVersPdf } = require('./reportStyle');
const { enregistrerPolices } = require('./reportFonts');
const { renderReport } = require('./reportRenderer');
const { SECTIONS_NARRATIF } = require('./reportDraftMigration');
const { sectionsDuModele } = require('./reportSectionsModele');

const SAMPLE_SECTION_TEXT = 'Texte fictif d\'une section à rédiger.';

const DATE_FIGEE = new Date('2026-01-15T09:00:00Z');

const TEXTES = Object.freeze({
  executive_summary: 'Synthèse fictive du dossier présentée pour visualiser la mise en page du modèle.',
  key_findings: 'Premier constat fictif.\n\nSecond constat fictif, plus long, afin de vérifier le retour à la ligne et la justification du texte dans la zone utile de la page.',
  ioc_analysis: 'Analyse fictive des indicateurs de compromission.',
  timeline_analysis: 'Chronologie fictive de l\'intrusion.',
  recommendations: 'Recommandation fictive : isoler le poste concerné.\n\nRecommandation fictive : renouveler les identifiants.',
  analyst_note: 'Note d\'analyste fictive.',
});

const SECTIONS_DONNEES = ['summary', 'evidence', 'timeline', 'iocs', 'mitre', 'killchain', 'workflow', 'triage', 'yara', 'threat_intel', 'bookmarks', 'hayabusa', 'sigma', 'custody', 'dfiq'];

function sectionsActives(contenu) {
  const liste = contenu && contenu.structure && contenu.structure.sections_donnees;
  const retenues = Array.isArray(liste) ? liste.filter((s) => SECTIONS_DONNEES.includes(s)) : SECTIONS_DONNEES;
  return new Set(retenues.length ? retenues : ['summary']);
}

function donneesApercu(contenu) {
  const blocs = {};
  for (const cle of [...SECTIONS_NARRATIF, 'analyst_note']) {
    blocs[cle] = TEXTES[cle] ? texteVersBlocs(TEXTES[cle]) : [];
  }
  for (const s of sectionsDuModele(contenu)) {
    if (s.editable) blocs[s.cle] = texteVersBlocs(s.starter_text || SAMPLE_SECTION_TEXT);
  }
  return {
    caseData: {
      case_number: 'APERCU-0001',
      title: 'Dossier fictif d\'aperçu',
      status: 'active',
      priority: 'MOYEN',
      investigator_name: 'Analyste Exemple',
      created_at: DATE_FIGEE,
      opened_at: DATE_FIGEE,
    },
    evidence: [
      { name: 'disque_exemple.E01', evidence_type: 'disk_image', hash_md5: '0'.repeat(32), hash_sha256: '0'.repeat(64), integrity: 'ok', is_highlighted: true, created_at: DATE_FIGEE },
    ],
    highlighted: [],
    iocs: [
      { ioc_type: 'domain', type: 'domain', value: 'exemple.invalid', is_malicious: true, severity: 7 },
      { ioc_type: 'ip', type: 'ip', value: '192.0.2.10', is_malicious: false, severity: 2 },
    ],
    network: [],
    mitre: [
      { tactic: 'Execution', technique_id: 'T1059', technique_name: 'Command and Scripting Interpreter' },
      { tactic: 'Persistence', technique_id: 'T1547', technique_name: 'Boot or Logon Autostart Execution' },
    ],
    triage: [],
    yara: [],
    correl: [],
    hayabusa: [],
    sigma: [],
    bookmarks: [],
    pins: [],
    notes: [],
    steps: [],
    dfiq: null,
    aiNarrative: null,
    blocs,
    noteBlocs: blocs.analyst_note,
    versionExport: null,
    iaNonValidee: {},
    narrativeOrigine: 'analyste',
    narrativeModel: null,
    analystNotes: null,
    sources: [],
    activeSections: sectionsActives(contenu),
    org: 'Organisation Exemple',
    classification: '',
    footerText: '',
    accentColor: null,
    generatedBy: 'Analyste Exemple',
    maintenant: DATE_FIGEE,
    diffusion: 'brouillon',
    apercu: true,
  };
}

const RE_SHA = /^[0-9a-f]{64}$/;

function empreintesLogos(contenu) {
  const trouvees = new Set();
  const pages = contenu && contenu.identite && contenu.identite.pages;
  if (!pages || typeof pages !== 'object') return [];
  const ajouter = (v) => {
    if (typeof v === 'string' && RE_SHA.test(v)) trouvees.add(v);
  };
  const fond = (f) => {
    if (f && typeof f === 'object' && f.type === 'image') ajouter(f.asset);
  };
  for (const variante of Object.values(pages)) {
    if (!variante || typeof variante !== 'object') continue;
    if (Array.isArray(variante.logos)) for (const l of variante.logos) ajouter(l && l.asset);
    for (const bande of [variante.entete, variante.pied]) if (bande) fond(bande.fond);
    if (variante.garde) fond(variante.garde.fond);
  }
  return [...trouvees];
}

function ouvrirDocument(contenu, info) {
  const personnalise = estPersonnalise(contenu);
  const geo = geometrie(contenu);
  const options = personnalise
    ? { size: [geo.PW, geo.PH], margin: 0, bufferPages: true, autoFirstPage: false, info }
    : { size: 'A4', margin: 0, bufferPages: true, info };
  const doc = new PDFDocument(options);
  const style = resoudreStyle(contenu);
  const styleBlocs = styleVersPdf(style);
  if (style) enregistrerPolices(doc, styleBlocs.cles);
  return { doc, styleBlocs, personnalise };
}

async function genererApercu(db, templateId, contenu) {
  const { doc, styleBlocs } = ouvrirDocument(contenu, { Title: 'Aperçu du modèle', Creator: 'Heimdall DFIR' });
  const images = await lireLogos(db, templateId, empreintesLogos(contenu));
  const morceaux = [];
  doc.on('data', (m) => morceaux.push(m));
  const fini = new Promise((resolve, reject) => {
    doc.on('end', resolve);
    doc.on('error', reject);
  });
  renderReport(doc, { ...donneesApercu(contenu), modeleContenu: contenu, images, styleBlocs, diffusion: 'brouillon' });
  doc.end();
  await fini;
  return Buffer.concat(morceaux);
}

module.exports = { donneesApercu, genererApercu, empreintesLogos, ouvrirDocument, DATE_FIGEE };
