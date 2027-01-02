const crypto = require('crypto');
const templatesStore = require('./reportTemplatesStore');
const { buildDfiqReportData } = require('./reportRenderer');
const { numeroterSources, resoudreSources } = require('./reportSources');
const { resoudreMentionsPourPdf } = require('./reportMentionsPdf');
const { resoudreLiensPourPdf } = require('./reportLiensPdf');
const { resoudreImagesPourPdf, imageHashes } = require('./reportImages');
const { resoudreAnalysesPourPdf } = require('./reportAnalyses');
const { confianceEffective } = require('./reportConfiance');
const { preparerExportNeutralise } = require('./reportExportNeutralisation');
const { brouillonDepuisEtat } = require('./reportBrouillonEtat');
const { removalReport, needsRemovalConfirmation, distributionFor } = require('./reportExportTarget');
const exportPseudonyms = require('./reportExportPseudonyms');

function checkRemovedItems(view, { annexData, activeSections, revisionId, confirmation }) {
  const removal = removalReport(view, annexData, activeSections, revisionId);
  if (needsRemovalConfirmation(removal) && confirmation !== removal.annex_items.digest) {
    throw new templatesStore.ErreurModeleStore(409, 'annex_items_unconfirmed',
      'Du contenu retiré reste visible dans cet export : confirmation requise', removal);
  }
  return removal;
}

function checkPseudonyms(view, { digest: tableDigest, people }, confirmation) {
  const hashes = imageHashes(brouillonDepuisEtat(view.ydoc).blocs);
  const images = hashes.length;
  const digest = crypto.createHash('sha256').update([tableDigest, ...hashes.sort()].join('\n')).digest('hex');
  if (confirmation?.digest !== digest || confirmation.images !== images) {
    throw new templatesStore.ErreurModeleStore(409, 'pseudonyms_unconfirmed',
      'Les pseudonymes et les images doivent être vérifiés avant une version finale', { digest, people, images });
  }
  return images;
}

async function resolveBlocks(pool, caseId, blocks, trusted, audit) {
  const numbered = numeroterSources({ blocs: blocks });
  const sources = await resoudreSources(pool, caseId, numbered.sources);
  const mentions = await resoudreMentionsPourPdf(pool, caseId, numbered.blocs, undefined, { confiance: trusted });
  const linked = await resoudreLiensPourPdf(pool, caseId, mentions.blocs);
  const illustrated = await resoudreImagesPourPdf(pool, caseId, linked, { auditer: audit });
  const resolved = await resoudreAnalysesPourPdf(pool, caseId, illustrated);
  const { analyst_note: noteBlocs, ...blocs } = resolved;
  return { blocs, noteBlocs, sources, mentionsAnnexe: mentions.annexe };
}

async function buildExportContent(pool, {
  caseId, caseData, annexData, template, presentation, narrative, blocks, view, version, diffusion, layout, pseudonyms, author, audit,
}) {
  const { confiance, sha256: trustedSha256 } = await confianceEffective(pool, template.contenu);
  const { blocs, noteBlocs, sources, mentionsAnnexe } = await resolveBlocks(pool, caseId, blocks, confiance, audit);
  const { draft } = narrative;
  const distribution = distributionFor(view);

  let data = {
    pdfInfo: {
      Title: `Rapport Forensique - ${caseData.case_number}`,
      Author: author,
      Subject: caseData.title,
      ...(version ? { Keywords: `version_id=${version.id}; content_hash=${version.contentHash}; hash_algo=${version.hashAlgo}` } : {}),
    },
    caseData,
    evidence: annexData.evidence,
    highlighted: annexData.evidence.filter((e) => e.is_highlighted),
    iocs: annexData.iocs,
    network: annexData.network,
    mitre: annexData.mitre,
    triage: annexData.triage,
    yara: annexData.yara,
    correl: annexData.correl,
    hayabusa: annexData.hayabusa,
    sigma: annexData.sigma,
    bookmarks: annexData.bookmarks,
    pins: annexData.pins,
    notes: annexData.notes,
    steps: annexData.steps,
    dfiq: buildDfiqReportData(annexData.dfiqRows),
    aiNarrative: narrative.text,
    blocs,
    ...(draft.titres ? { sectionTitles: draft.titres } : {}),
    ...(draft.ordre ? { sectionOrder: draft.ordre } : {}),
    noteBlocs,
    versionExport: version ? { id: version.id, numero: version.numero, contentHash: version.contentHash, hashAlgo: version.hashAlgo } : null,
    diffusion,
    ...(version?.interimNumber ? { interimNumber: version.interimNumber } : {}),
    ...(version?.creeLe ? { maintenant: new Date(version.creeLe) } : {}),
    modeleContenu: template.contenu,
    miseEnPage: layout,
    iaNonValidee: draft.iaNonValidee,
    narrativeOrigine: narrative.origin,
    narrativeModel: narrative.model,
    sources,
    mentionsAnnexe,
    ...presentation,
    generatedBy: author,
    ...(distribution ? { distribution } : {}),
  };

  if (pseudonyms) {
    data = { ...exportPseudonyms.pseudonymizeExport(data, pseudonyms.replacer), pseudonymized: true };
    const areas = exportPseudonyms.residualNames(data, pseudonyms.replacer);
    if (areas.length > 0) {
      throw new templatesStore.ErreurModeleStore(409, 'residual_names', 'Des noms de la table restent dans cet export', { areas });
    }
  }
  const defanged = preparerExportNeutralise(data, { confiance, analysesVerified: pseudonyms !== null });
  const { pdfInfo, ...content } = defanged.donnees;
  return {
    pdfInfo,
    content,
    templateContent: data.modeleContenu,
    distribution,
    defangAudit: {
      regle: 'r1',
      confiance_sha256: trustedSha256,
      exceptions: defanged.stats.exceptions,
      liens_retires: defanged.stats.liens_retires,
      indicateurs: defanged.stats.indicateurs,
    },
  };
}

module.exports = { checkRemovedItems, checkPseudonyms, buildExportContent };
