const express = require('express');
const APP_VERSION = require('../../package.json').version;
const { renderReport, buildDfiqReportData } = require('../services/reportRenderer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { pool } = require('../config/database');
const { authenticate, auditLog, auditCritical } = require('../middleware/auth');
const { caseAccessParam, canAccessCase, ELEVATED } = require('../middleware/caseAccess');
const { origineDuNarratif } = require('../services/reportNarrative');
const { numeroterSources, resoudreSources } = require('../services/reportSources');
const { resoudreMentionsPourPdf } = require('../services/reportMentionsPdf');
const { resoudreLiensPourPdf, preuvesCitees } = require('../services/reportLiensPdf');
const { attribuerNumeros } = require('../services/reportPieces');
const { confianceEffective } = require('../services/reportConfiance');
const { preparerExportNeutralise } = require('../services/reportExportNeutralisation');
const exportPseudonyms = require('../services/reportExportPseudonyms');
const { createReplacer } = require('../services/reportPseudonyms');
const { readTable, readSummary } = require('../services/reportPseudonymStore');
const { resoudreImagesPourPdf, contientImages, imageHashes } = require('../services/reportImages');
const { resoudreAnalysesPourPdf } = require('../services/reportAnalyses');
const { loadAnnexData } = require('../services/reportExportData');
const {
  ALL_DATA_SECTIONS, parseExportTarget, filterForExport, distributionFor, removalReport, exportFilename, needsRemovalConfirmation, TlpBelowReportError,
} = require('../services/reportExportTarget');
const { resolveAudienceTemplate, getApprovedRevision } = require('../services/reportAudienceTemplates');
const notebookDocs = require('../services/notebookDocs');
const reportDocs = require('../services/reportDocRegistry');
const { narratifRedige, texteVersBlocs } = require('../services/reportRichText');
const { SECTIONS_NARRATIF } = require('../services/reportDraftMigration');
const { EXTRA_KEYS } = require('../services/reportCustomSections');
const { InterimError, announcedIocs, recordInterim, requireInterim, requireSafeSection } = require('../services/reportInterim');
const Y = require('yjs');
const { brouillonDepuisEtat } = require('../services/reportBrouillonEtat');
const { reglagesMiseEnPage } = require('../services/reportCanonique');
const { pageMarginsOf, withPageMargins } = require('../services/reportPageMargins');
const { creerVersion, hashDepuisYdoc, verrouillerVersions } = require('../services/reportHistoryStore');
const { HASH_ALGO } = require('../services/reportCanonique');
const { reserverVersionLourde, reserverRenduImages, repondreLimite } = require('../services/reportRateLimite');
const { resumerBorne, reste, compteurs, lireConfirmation, targetDigest } = require('../services/reportVerificationFinale');
require('../services/reportCommentaires');
const { verifierCoherenceApprobation } = require('../services/reportRevue');
const { reconcilierParDossier } = require('../services/reportExportOrphelins');
const { produireNarratif, ErreurNarratif } = require('../services/reportAiDraft');
const templatesStore = require('../services/reportTemplatesStore');
const { ouvrirDocument, empreintesLogos } = require('../services/reportApercuModele');
const { resoudrePalette } = require('../services/reportStyle');
const { lireLogos } = require('../services/reportTemplateAssets');
const renduModele = require('../services/reportRenduModele');
const { verifierDiffusion } = renduModele;
const { configDepuisContenu } = require('../services/reportTemplates');
const { renderWord, DOCX_MIME } = require('../services/reportWord');

const apercusEnCours = new Set();

function blocsDepuisNarratif(narratif) {
  const blocs = {};
  for (const cle of SECTIONS_NARRATIF) {
    const texte = narratif && typeof narratif[cle] === 'string' ? narratif[cle] : '';
    blocs[cle] = texte.trim() ? texteVersBlocs(texte) : [];
  }
  return blocs;
}

function blocsDepuisNotes(notes) {
  const elements = typeof notes === 'string' ? [{ title: null, text: notes }]
    : Array.isArray(notes) ? notes.map((n) => (typeof n === 'string' ? { title: null, text: n } : { title: n && n.title, text: n && (n.text || n.note) })) : [];
  const morceaux = elements
    .filter((n) => typeof n.text === 'string' && n.text.trim())
    .map((n) => (typeof n.title === 'string' && n.title.trim() ? `${n.title.trim()}\n\n${n.text.trim()}` : n.text.trim()));
  return morceaux.length ? texteVersBlocs(morceaux.join('\n\n')) : [];
}

const lireCarnet = (caseId) => notebookDocs.lire(pool, caseId).then((r) => r.content || '').catch(() => '');

const logger = require('../config/logger').default;
const { resolveForCase } = require('../services/aiProviders/resolver');
const { toPublicAiError } = require('../services/aiProviders/publicError');

function repondreErreurFournisseur(res, chemin, err) {
  logger.error(`[report] ${chemin} error:`, err && err.message);
  const publique = toPublicAiError(err);
  return res.status(publique.status).json(publique.body);
}

const router = express.Router();
router.use(authenticate);
router.param('caseId', caseAccessParam);

// Generate the AI narrative ONLY (for the analyst to review/edit in the code editor
// before it's baked into the PDF). Returns { narrative: {field: text, ...} }.
router.post('/:caseId/ai-draft', authenticate, async (req, res) => {
  try {
    const caseId = String(req.params.caseId).toLowerCase();
    let resultat;
    try {
      resultat = await produireNarratif(pool, {
        caseId, userId: req.user.id, ip: req.ip, notes: req.body && req.body.notes,
      });
    } catch (err) {
      if (err instanceof ErreurNarratif) {
        if (err.type === 'cas_introuvable') return res.status(404).json({ error: 'Cas non trouvé' });
        if (err.type === 'ia_indisponible') return res.status(503).json({ error: "L'IA n'est pas configurée sur cette instance (OLLAMA_URL absent)." });
        return repondreErreurFournisseur(res, 'ai-draft', err.cause);
      }
      throw err;
    }
    await auditLog(req.user.id, 'report_ai_draft', 'case', caseId, {}, req.ip);
    res.json({ narrative: resultat.narrative, ai_generated: true, model: resultat.modele });
  } catch (err) {
    logger.error('[report] ai-draft error:', err.message);
    res.status(500).json({ error: 'Échec de la génération IA : ' + (err && err.publique ? err.message : 'service IA indisponible.') });
  }
});

// Generate a focused markdown narrative from analyst bookmarks only.
// Lighter than ai-draft — no full case context — so it runs fast and stays
// faithful to what the analyst explicitly flagged.
router.post('/:caseId/bookmark-narrative', authenticate, async (req, res) => {
  try {
    const { caseId } = req.params;
    const [caseRes, bmsRes] = await Promise.all([
      pool.query('SELECT title, case_number, status FROM cases WHERE id = $1', [caseId]),
      pool.query(
        `SELECT title, description, mitre_technique, mitre_tactic, event_timestamp
           FROM timeline_bookmarks WHERE case_id = $1 AND source != 'mitre'
           ORDER BY event_timestamp NULLS LAST LIMIT 30`,
        [caseId],
      ),
    ]);
    if (!caseRes.rows.length) return res.status(404).json({ error: 'Cas non trouvé' });
    if (!bmsRes.rows.length) return res.status(400).json({ error: 'Aucun bookmark trouvé pour ce cas.' });

    let binding;
    try {
      binding = await resolveForCase(pool, { caseId, userId: req.user.id, ip: req.ip });
    } catch (err) {
      return repondreErreurFournisseur(res, 'bookmark-narrative', err);
    }
    if (binding.local && !process.env.OLLAMA_URL) return res.status(503).json({ error: "IA non configurée (OLLAMA_URL absent)." });

    const c = caseRes.rows[0];
    const bookmarks = bmsRes.rows;

    const bkmLines = bookmarks.map((b, i) =>
      `${i + 1}. [${b.event_timestamp ? new Date(b.event_timestamp).toISOString().slice(0, 16) : '—'}] ${b.title || '(sans titre)'}` +
      (b.description ? `\n   Note : ${b.description}` : '') +
      (b.mitre_tactic  ? `\n   Tactic : ${b.mitre_tactic}`  : '') +
      (b.mitre_technique ? ` | Technique : ${b.mitre_technique}` : ''),
    ).join('\n\n');

    const sys = [
      'Tu es un analyste DFIR senior. Tu rédiges un narratif d\'investigation concis en markdown, uniquement fondé sur les observations de l\'analyste listées ci-dessous.',
      'RÈGLES IMPÉRATIVES :',
      '- N\'invente aucun fait, IOC, date ou technique absents des données.',
      '- Si une information manque, ne l\'extrapole pas — reste factuel.',
      '- Format : markdown, titres ## pour chaque phase ATT&CK identifiée, liste à puces pour les faits.',
      '- Longueur cible : 150-250 mots.',
      '- Langue : français.',
    ].join('\n');

    const userMsg =
      `Cas : ${c.case_number} — ${c.title} (statut : ${c.status})\n\n` +
      `OBSERVATIONS DE L'ANALYSTE (${bookmarks.length} bookmark(s)) :\n\n${bkmLines}\n\n` +
      `Rédige le narratif d'investigation markdown fondé sur ces observations.`;

    let narrative;
    let model;
    try {
      if (binding.local) {
        model = await require('../services/aiService').resolveModel(pool, binding, undefined, 'fast').catch(() => undefined);
      }
      if (!model) model = binding.local ? undefined : binding.defaultModel;
      if (!model) model = await binding.provider.selectModel('fast');
      narrative = await binding.provider.chat({
        model,
        messages: [{ role: 'system', content: sys }, { role: 'user', content: userMsg }],
        thinkingMode: 'no_think',
        temperature: 0.3,
        context: binding.context,
      });
    } catch (err) {
      return repondreErreurFournisseur(res, 'bookmark-narrative', err);
    }

    await auditLog(req.user.id, 'bookmark_narrative_draft', 'case', caseId, { bookmarks: bookmarks.length }, req.ip);
    res.json({ narrative: String(narrative).trim(), ai_generated: true, model: model || null });
  } catch (err) {
    logger.error('[report] bookmark-narrative error:', err.message);
    res.status(500).json({ error: 'Échec génération narratif : service IA indisponible.' });
  }
});

const MAX_NOTES_CARACTERES = 100000;
const MAX_NOTES_ELEMENTS = 200;

function notesAcceptables(notes) {
  if (notes === undefined || notes === null) return true;
  const longueur = (v) => (typeof v === 'string' ? v.length : 0);
  if (typeof notes === 'string') return notes.length <= MAX_NOTES_CARACTERES;
  if (!Array.isArray(notes) || notes.length > MAX_NOTES_ELEMENTS) return false;
  let total = 0;
  for (const n of notes) {
    if (typeof n === 'string') total += n.length;
    else if (n === null || n === undefined) continue;
    else if (typeof n === 'object' && !Array.isArray(n)) {
      if (['text', 'note', 'title'].some((k) => n[k] != null && typeof n[k] !== 'string')) return false;
      total += longueur(n.text) + longueur(n.note) + longueur(n.title);
    } else return false;
    if (total > MAX_NOTES_CARACTERES) return false;
  }
  return true;
}

const MAX_PRESENTATION_CARACTERES = 200;

function presentationAcceptable(corps) {
  return ['organization', 'classification', 'footer_text'].every((k) => {
    const v = corps?.[k];
    return v === undefined || v === null || (typeof v === 'string' && v.length <= MAX_PRESENTATION_CARACTERES);
  });
}

function presentationDuGabarit(v) {
  if (typeof v === 'string') return v.slice(0, MAX_PRESENTATION_CARACTERES);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v).slice(0, MAX_PRESENTATION_CARACTERES);
  return undefined;
}

const RE_ID_MODELE = /^\d{1,9}$/;

function idModeleClient(v) {
  if (typeof v === 'number' && Number.isInteger(v) && v > 0 && v <= 999999999) return v;
  if (typeof v === 'string' && RE_ID_MODELE.test(v) && Number(v) > 0) return Number(v);
  return null;
}

async function configDuModele(templateId, contenu) {
  let extras = {};
  try {
    const { rows } = await pool.query('SELECT config FROM report_templates WHERE id = $1', [templateId]);
    const stockee = rows[0] && rows[0].config;
    if (stockee && typeof stockee === 'object' && typeof stockee.use_ai === 'boolean') extras = { use_ai: stockee.use_ai };
  } catch (err) {
    logger.warn('[report] template options unavailable:', err && err.message);
  }
  return configDepuisContenu(contenu, extras);
}

async function choisirModeleExport(caseId, templateIdClient, user) {
  if (templateIdClient !== undefined && templateIdClient !== null && templateIdClient !== '') {
    const id = idModeleClient(templateIdClient);
    if (id === null) return null;
    const modele = await templatesStore.lireModele(pool, id);
    if (!modele || !modele.revision) return null;
    if (modele.archive_le && !ELEVATED.has(user.role)) return null;
    const stockee = modele.config && typeof modele.config === 'object' ? modele.config : {};
    const extras = typeof stockee.use_ai === 'boolean' ? { use_ai: stockee.use_ai } : {};
    return { revisionId: modele.revision.id, templateId: modele.id, config: configDepuisContenu(modele.revision.contenu, extras), contenu: modele.revision.contenu };
  }
  const resolu = await templatesStore.resoudreModele(pool, caseId);
  return { revisionId: resolu.revision_id, templateId: resolu.template_id, config: await configDuModele(resolu.template_id, resolu.contenu), contenu: resolu.contenu };
}

async function figerVersionExport(caseId, userId, ip, templateRevisionId = null, options = {}) {
  const diffusion = options.diffusion ?? null;
  const gele = await reportDocs.geler(pool, caseId);
  const modificationsExclues = gele.modificationsExclues === true;
  let obligatoiresVides = [];
  let verification = null;
  let coherenceDeclaree = null;
  const view = filterForExport(gele.ydoc, options.target);
  if (diffusion) {
    const etat = brouillonDepuisEtat(gele.ydoc);
    verifierDiffusion(diffusion, etat.iaNonValidee);
    if (renduModele.estPersonnalise(options.contenu)) {
      obligatoiresVides = renduModele.sectionsVides(etat, options.contenu).filter((s) => !view.excludedSections.includes(s));
      if (diffusion === 'finale' && obligatoiresVides.length) {
        throw new templatesStore.ErreurModeleStore(409, 'sections_obligatoires_vides', 'Des sections obligatoires sont vides', { sections: obligatoiresVides });
      }
    }
    if (diffusion === 'finale' && modificationsExclues) {
      throw new templatesStore.ErreurModeleStore(409, 'modifications_non_enregistrees', 'Des modifications ne sont pas encore enregistrées');
    }
  }
  const empreinte = hashDepuisYdoc(gele.ydoc);
  const tracerConfirmationVerification = async (client, version) => {
    if (coherenceDeclaree === null || verification === null) return;
    const { confirmee: _confirmee, ...compte } = verification;
    await auditCritical(client, userId, 'report_verification_finale_confirmee', 'report_version', version.id, {
      case_id: caseId,
      version_id: version.id,
      content_hash: version.content_hash,
      ...compte,
      coherence_declarees_client: coherenceDeclaree,
    }, ip);
  };
  const client = await pool.connect();
  let libere = false;
  let revenirEnBrouillon = false;
  try {
    await client.query('BEGIN');
    await verrouillerVersions(client, caseId);
    if (diffusion === 'finale') {
      const lue = await client.query(
        'SELECT statut, empreinte_approuvee, template_revision_approuvee, version_approuvee_id FROM report_revues WHERE case_id = $1 FOR UPDATE',
        [caseId],
      );
      const revue = lue.rows[0] ?? { statut: 'brouillon', empreinte_approuvee: null, template_revision_approuvee: null };
      const approuvee = revue.statut === 'approuve' || revue.statut === 'livre';
      let raison = null;
      if (!approuvee) raison = 'non_approuve';
      else if (revue.empreinte_approuvee !== empreinte) raison = 'contenu_modifie';
      else {
        const { audience } = view.target;
        const expected = audience === null
          ? revue.template_revision_approuvee ?? null
          : await getApprovedRevision(client, caseId, revue.version_approuvee_id, audience);
        if (audience !== null && expected === null) {
          throw new templatesStore.ErreurModeleStore(409, 'audience_not_approved', "Ce public n'a pas été approuvé");
        }
        if (expected !== (templateRevisionId ?? null)) raison = 'modele_different';
      }
      if (raison) {
        revenirEnBrouillon = approuvee;
        throw new templatesStore.ErreurModeleStore(409, 'revue_non_approuvee', "L'export final exige un rapport approuvé", { statut: revue.statut, raison });
      }
      let resume;
      try {
        resume = await resumerBorne(client, caseId, gele.ydoc);
      } catch (err) {
        if (err && err.code === '57014') {
          throw new templatesStore.ErreurModeleStore(503, 'verification_delai', 'La vérification finale a dépassé le délai imparti');
        }
        throw err;
      }
      if (resume.suggestions_en_attente > 0) {
        throw new templatesStore.ErreurModeleStore(409, 'suggestions_en_attente', 'Des suggestions sont en attente', { n: resume.suggestions_en_attente });
      }
      const compte = compteurs(resume);
      const aSignaler = reste(resume);
      const confirmation = options.confirmation;
      const condense = view.targeted ? targetDigest(resume, view.target, templateRevisionId) : resume.condenseCompteurs;
      if (aSignaler && (confirmation?.empreinte !== resume.empreinte || confirmation?.condense !== condense)) {
        throw new templatesStore.ErreurModeleStore(409, 'verification_non_confirmee', 'La vérification finale doit être confirmée', {
          ...compte, empreinte: resume.empreinte, condenseCompteurs: condense,
        });
      }
      verification = {
        ...compte,
        ...(view.targeted ? { audience: view.target.audience ?? 'full', tlp: view.target.tlp, template_revision_id: templateRevisionId } : {}),
        ...(aSignaler ? { confirmee: true } : {}),
      };
      coherenceDeclaree = aSignaler ? (confirmation?.coherence ?? []) : null;
    }
    if (options.checkView) options.checkView(view);
    const interimNumber = options.interim ? await requireInterim(client, caseId, gele.ydoc) : null;
    if (diffusion === 'finale' && !options.interim) await requireSafeSection(client, caseId, gele.ydoc);
    const interimIocs = options.interim ? await announcedIocs(client, {
      caseId, audience: view.target.audience ?? 'full', exported: view.ydoc, confirmed: options.confirmedIocs, annexPrinted: options.iocAnnex,
    }) : null;
    const brutExport = brouillonDepuisEtat(view.ydoc);
    const blocsExport = {};
    for (const cle of [...SECTIONS_NARRATIF, 'analyst_note']) blocsExport[cle] = brutExport.blocs[cle] || [];
    for (const cle of EXTRA_KEYS) if (brutExport.blocs[cle]) blocsExport[cle] = brutExport.blocs[cle];
    const piecesCitees = await preuvesCitees(client, caseId, blocsExport);
    if (piecesCitees.length > 0) await attribuerNumeros(client, caseId, piecesCitees);
    const derniere = await client.query(
      `SELECT id, case_id, numero, nature, libelle, created_by, log_seq, content_hash, hash_algo, restaure_depuis, template_revision_id, diffusion, created_at
         FROM report_versions WHERE case_id = $1 AND nature = 'export' ORDER BY created_at DESC, id DESC LIMIT 1`,
      [caseId],
    );
    const existante = derniere.rows[0];
    if (existante && existante.content_hash === empreinte && existante.hash_algo === HASH_ALGO
      && (existante.template_revision_id ?? null) === (templateRevisionId ?? null)
      && existante.diffusion !== null && existante.diffusion === diffusion) {
      await tracerConfirmationVerification(client, existante);
      await client.query('COMMIT');
      return { version: existante, view, interimNumber, interimIocs, reutilisee: true, modificationsExclues, obligatoiresVides, verification };
    }
    const version = await creerVersion(client, caseId, {
      nature: 'export', createdBy: userId, logSeq: gele.logSeq, ydoc: gele.ydoc, ip, sansQuota: true, modificationsExclues, templateRevisionId, diffusion,
    });
    await tracerConfirmationVerification(client, version);
    await client.query('COMMIT');
    return { version, view, interimNumber, interimIocs, reutilisee: false, modificationsExclues, obligatoiresVides, verification };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    client.release();
    libere = true;
    if (revenirEnBrouillon) await verifierCoherenceApprobation(pool, caseId);
    throw err;
  } finally {
    if (!libere) client.release();
  }
}

async function exporterEnTransaction(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const resultat = await fn(client);
    await client.query('COMMIT');
    return resultat;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function modeleDuPublic(caseId, audience) {
  const r = await resolveAudienceTemplate(pool, caseId, audience);
  return { revisionId: r.revision_id, templateId: r.template_id, config: await configDuModele(r.template_id, r.contenu), contenu: r.contenu };
}

// Reports with a marking are named after it, so that two audiences cannot be confused. No removal count in the name.
function nomTelechargement(report, caseNumber, versionNumber) {
  const version = report.interim_number ? `${versionNumber}_Etape-${report.interim_number}` : versionNumber;
  const marked = Boolean(report.tlp) || (Boolean(report.audience) && report.audience !== 'full');
  const extension = report.format === 'docx' ? 'docx' : 'pdf';
  // The case number may hold a name; the stored title already carries the replaced one.
  if (report.pseudonymized) return exportFilename(report.title.replace(/^Rapport(?: d'étape \d+)? - /, ''), report.audience, report.tlp, version, extension);
  return marked ? exportFilename(caseNumber, report.audience, report.tlp, version, extension) : `${report.title}.${extension}`;
}

router.post('/:caseId/generate', authenticate, async (req, res) => {
  let filePath = null;
  let flux = null;
  let abandonne = false;
  let cleApercu = null;
  let versionExport = null;
  let exportTermine = false;
  let neutralisationAudit = null;
  let reservation = null;
  let reservationImages = null;
  let requested = null;
  let removal = null;
  const libererImages = () => {
    if (reservationImages) {
      reservationImages.liberer();
      reservationImages = null;
    }
  };
  res.once('close', libererImages);
  const reserverImages = (blocs) => {
    if (reservationImages || !contientImages(blocs)) return null;
    const r = reserverRenduImages(req.user.id, { apercu: req.body?.apercu === true });
    if (!r.ok) return r;
    reservationImages = r;
    return null;
  };
  const libererReservation = () => {
    if (reservation) {
      reservation.liberer();
      reservation = null;
    }
  };
  const tracerEchecExport = async (err, raison) => {
    if (!versionExport || exportTermine) return;
    exportTermine = true;
    try {
      await auditCritical(pool, req.user.id, 'report_export_failed', 'report_version', versionExport.id, {
        case_id: String(req.params.caseId).toLowerCase(),
        version_id: versionExport.id,
        diffusion: versionExport.diffusion,
        ...(versionExport.reutilisee ? { version_reutilisee: true } : {}),
        reason: raison || (err && (err.code || err.name)) || 'erreur',
      }, req.ip);
    } catch (auditErr) {
      logger.error('Report export failure audit failed:', auditErr && auditErr.message);
    }
  };
  const tracerRefusExport = async (err, caseId, diffusion) => {
    if (!(err instanceof templatesStore.ErreurModeleStore) && !(err instanceof InterimError)) return;
    if (!(err instanceof InterimError) && err.code !== 'passages_ia_non_valides' && err.code !== 'sections_obligatoires_vides' && err.code !== 'verification_non_confirmee'
      && err.code !== 'revue_non_approuvee' && err.code !== 'suggestions_en_attente'
      && err.code !== 'audience_not_approved' && err.code !== 'annex_items_unconfirmed'
      && err.code !== 'pseudonyms_unconfirmed' && err.code !== 'residual_names') return;
    try {
      await auditCritical(pool, req.user.id, 'report_export_refused', 'case', caseId, {
        case_id: caseId,
        diffusion,
        code: err.code,
        sections: (err.details && err.details.sections) || [],
        ...(requested && requested.targeted ? { audience: requested.audience ?? 'full', tlp: requested.tlp } : {}),
        ...(err.code === 'verification_non_confirmee' ? { verification: err.details } : {}),
      }, req.ip);
    } catch (auditErr) {
      logger.error('Report export refusal audit failed:', auditErr && auditErr.message);
    }
  };
  const libererApercu = () => {
    if (cleApercu !== null) {
      apercusEnCours.delete(cleApercu);
      cleApercu = null;
    }
  };
  const abandonner = async (err) => {
    if (abandonne) return;
    abandonne = true;
    logger.error('Report generation failed:', err && (err.code || err.name));
    await tracerEchecExport(err);
    try {
      if (flux && !flux.closed) await new Promise((resolve) => { flux.once('close', resolve); flux.destroy(); });
      if (filePath) await fs.promises.unlink(filePath).catch(() => {});
    } catch (e) {
      logger.debug('Report cleanup failed:', e && e.code);
    }
    if (res.headersSent) return;
    if (err instanceof InterimError) res.status(err.status).json({ error: err.message, code: err.code, ...(err.details ? { details: err.details } : {}) });
    else res.status(500).json({ error: 'Erreur génération rapport' });
  };
  try {
    const caseId = String(req.params.caseId).toLowerCase();

    if (!notesAcceptables(req.body?.notes)) return res.status(400).json({ error: 'Notes trop volumineuses' });
    if (!presentationAcceptable(req.body)) return res.status(400).json({ error: 'Paramètres de présentation invalides' });
    if (req.body?.use_draft !== undefined && typeof req.body.use_draft !== 'boolean') return res.status(400).json({ error: 'Paramètres de présentation invalides' });
    if (req.body?.apercu !== undefined && typeof req.body.apercu !== 'boolean') return res.status(400).json({ error: 'Paramètres de présentation invalides' });
    const apercu = req.body?.apercu === true;
    if (apercu && req.body.use_draft !== true) return res.status(400).json({ error: 'Paramètres de présentation invalides' });
    const diffusionDemandee = req.body?.diffusion;
    if (diffusionDemandee !== undefined && diffusionDemandee !== 'brouillon' && diffusionDemandee !== 'finale') {
      return res.status(400).json({ error: 'Diffusion attendue : brouillon ou finale', code: 'diffusion_invalide' });
    }
    if (diffusionDemandee === 'finale' && (req.body.use_draft !== true || apercu)) {
      return res.status(400).json({ error: 'La diffusion finale exige le brouillon et un export versionné', code: 'diffusion_sans_brouillon' });
    }
    if (req.body?.outrepasser_obligatoires === true && diffusionDemandee === 'finale') {
      return res.status(400).json({ error: "L'export final ne peut pas outrepasser les sections obligatoires", code: 'outrepasser_interdit_finale' });
    }
    const confirmationVerification = lireConfirmation(req.body?.confirmation_verification);
    if (confirmationVerification === undefined) {
      return res.status(400).json({ error: 'Confirmation de vérification invalide', code: 'confirmation_invalide' });
    }
    requested = parseExportTarget(req.body?.audience, req.body?.tlp);
    if (!requested) return res.status(400).json({ error: 'Public ou niveau TLP invalide', code: 'invalid_target' });
    if (requested.targeted && req.body?.use_draft !== true) {
      return res.status(400).json({ error: 'Le choix du public ou du TLP exige le brouillon', code: 'target_requires_draft' });
    }
    const annexConfirmation = req.body?.annex_items_confirmation ?? null;
    if (annexConfirmation !== null && !(typeof annexConfirmation === 'string' && /^[0-9a-f]{64}$/.test(annexConfirmation))) {
      return res.status(400).json({ error: 'Confirmation des annexes invalide', code: 'invalid_annex_confirmation' });
    }
    const pseudonymize = req.body?.pseudonymize ?? false;
    if (typeof pseudonymize !== 'boolean') return res.status(400).json({ error: 'Option de pseudonymes invalide', code: 'invalid_pseudonymize' });
    if (pseudonymize && req.body?.use_draft !== true) {
      return res.status(400).json({ error: 'Les pseudonymes exigent le brouillon', code: 'pseudonyms_require_draft' });
    }
    const pseudonymConfirmation = req.body?.pseudonym_confirmation ?? null;
    if (pseudonymConfirmation !== null && !(typeof pseudonymConfirmation === 'object' && /^[0-9a-f]{64}$/.test(String(pseudonymConfirmation.digest))
      && Number.isInteger(pseudonymConfirmation.images) && pseudonymConfirmation.images >= 0)) {
      return res.status(400).json({ error: 'Confirmation des pseudonymes invalide', code: 'invalid_pseudonym_confirmation' });
    }
    const interim = req.body?.interim ?? false;
    if (typeof interim !== 'boolean' || (interim && diffusionDemandee !== 'finale')) {
      return res.status(400).json({ error: "Un rapport d'étape exige un export final", code: 'invalid_interim' });
    }
    const format = req.body?.format ?? 'pdf';
    if (format !== 'pdf' && format !== 'docx') return res.status(400).json({ error: 'Format attendu : pdf ou docx', code: 'invalid_format' });
    const word = format === 'docx';
    if (word && (req.body?.use_draft !== true || apercu)) {
      return res.status(400).json({ error: "L'export Word exige le brouillon et un export versionné", code: 'word_requires_draft' });
    }
    if (word && diffusionDemandee === 'finale') {
      return res.status(400).json({ error: 'Un fichier Word est une copie de travail, jamais une version finale', code: 'word_not_final' });
    }
    const diffusion = req.body?.use_draft === true && !apercu ? (diffusionDemandee || 'brouillon') : null;
    if (apercu) {
      if (apercusEnCours.has(req.user.id)) return res.status(429).json({ error: 'Aperçu déjà en cours' });
      apercusEnCours.add(req.user.id);
      cleApercu = req.user.id;
      res.once('close', libererApercu);
    }

    const {
      templateId,
      sections: bodySections,          // ad-hoc section list chosen by the analyst (overrides template)
      notes: analystNotes,             // free-text analyst note(s) to print on top of the report
      organization: bodyOrg,
      classification: bodyClass,
      footer_text: bodyFooter,
      color_accent: bodyAccent,
      use_ai: bodyUseAi,
      ai_narrative: bodyAiNarrative,   // analyst-edited AI narrative (from the code-editor) — used as-is when present
      use_draft: bodyUseDraft,
    } = req.body;
    const modeleRetenu = requested.targeted
      ? await modeleDuPublic(caseId, requested.audience)
      : await choisirModeleExport(caseId, templateId, req.user);
    if (!modeleRetenu) return res.status(404).json({ error: 'Template non trouvé', code: 'modele_introuvable' });
    const tplConfig = modeleRetenu.config;
    // Priority: explicit body selection → saved template → everything.
    const finale = diffusion === 'finale';
    const clientOverrides = !finale && !requested.targeted;
    const activeSections = new Set(
      (clientOverrides && Array.isArray(bodySections) && bodySections.length > 0) ? bodySections
        : (tplConfig?.sections || ALL_DATA_SECTIONS)
    );
    const org            = (clientOverrides && bodyOrg) || presentationDuGabarit(tplConfig?.organization) || 'Heimdall DFIR';
    const classification = (clientOverrides && bodyClass) || presentationDuGabarit(tplConfig?.classification) || 'CONFIDENTIEL';
    const footerText     = ((clientOverrides && bodyFooter != null) ? bodyFooter : presentationDuGabarit(tplConfig?.footer_text)) || '';
    const accentColor    = (clientOverrides && bodyAccent) || tplConfig?.color_accent || '#00d4ff';
    // AI enrichment is on by default when an LLM backend is configured (OLLAMA_URL),
    // unless explicitly disabled via the request body or template.
    const useAI          = (apercu || finale || requested.targeted) ? false : (bodyUseAi != null ? bodyUseAi : (tplConfig?.use_ai !== false));

    if (bodyUseDraft === true && !apercu) {
      reconcilierParDossier(pool, caseId);
      const reserve = await reserverVersionLourde(pool, req.user.id);
      if (!reserve.ok) {
        libererApercu();
        return repondreLimite(res, reserve.retryAfter);
      }
      reservation = reserve;
    }

    const caseResult = await pool.query(`
      SELECT c.*, u.full_name as investigator_name
      FROM cases c LEFT JOIN users u ON c.investigator_id = u.id
      WHERE c.id = $1
    `, [caseId]);

    if (caseResult.rows.length === 0) return res.status(404).json({ error: 'Cas non trouvé' });
    const caseData = caseResult.rows[0];

    let pseudonyms = null;
    if ((req.body?.pseudonymize ?? null) === null && ['executive', 'technical'].includes(requested.audience)) {
      const { people } = await readSummary(pool, caseId);
      if (people > 0) {
        throw new templatesStore.ErreurModeleStore(409, 'pseudonym_choice_required', 'La table des pseudonymes contient des personnes : indiquez si les noms sont remplacés');
      }
    }
    if (pseudonymize) {
      const { people, entries, digest } = await readTable(pool, caseId);
      const listed = people.filter((p) => p.terms.length > 0).length;
      if (listed === 0) throw new templatesStore.ErreurModeleStore(409, 'pseudonyms_empty', 'La table des pseudonymes est vide');
      pseudonyms = { replacer: createReplacer(entries), audit: { people: listed, digest } };
    }

    const annexData = await loadAnnexData(pool, caseId);

    const reportAi = require('../services/reportAi');
    // An analyst-edited narrative (from the code editor) is authoritative — use it as-is.
    const useDraft = bodyUseDraft === true;
    let aiNarrative = null;
    let brouillonRetenu = null;
    let miseEnPage = null;
    let brouillonContenu = false;
    let assiste = req.body?.narrative_ai_assisted;
    let view = null;
    if (useDraft) {
      const gele = await reportDocs.geler(pool, caseId);
      view = filterForExport(gele.ydoc, requested);
      const br = { ...brouillonDepuisEtat(view.ydoc), modificationsExclues: gele.modificationsExclues === true };
      aiNarrative = narratifRedige(br, SECTIONS_NARRATIF);
      const saturePre = reserverImages(br.blocs);
      if (saturePre) {
        libererApercu();
        libererReservation();
        return repondreLimite(res, saturePre.retryAfter, saturePre);
      }
      brouillonRetenu = br;
      if (apercu && br.miseEnPage) miseEnPage = br.miseEnPage;
      brouillonContenu = view.restricted || aiNarrative !== null;
      assiste = br.iaUtilisee;
    } else {
      aiNarrative = reportAi.sanitizeNarrative(bodyAiNarrative);
    }
    let narrativeOrigine = origineDuNarratif({ fourni: Boolean(aiNarrative), assiste });
    let narrativeModel = brouillonRetenu && typeof brouillonRetenu.modeleIa === 'string' ? brouillonRetenu.modeleIa : null;
    let aiNarrativeStatus = 'skipped';
    // The AI writes from the whole case, so it never replaces content the filter removed.
    if (!aiNarrative && useAI && !view?.restricted) {
      try {
        const binding = await resolveForCase(pool, { caseId, userId: req.user.id, ip: req.ip });
        if (binding.local && !reportAi.isAvailable()) throw new Error('OLLAMA_URL absent');
        const caseCtx = reportAi.buildContext(caseData, {
          evidence: annexData.evidence,
          iocs: annexData.iocs,
          mitre: annexData.mitre,
          hayabusa: annexData.hayabusa,
          sigma: annexData.sigma,
          yara: annexData.yara,
          triage: annexData.triage,
          bookmarks: annexData.bookmarks,
          pins: annexData.pins,
          notes: annexData.notes,
          analystNote: analystNotes,   // free-text note + analyst observations drive the narrative
          carnet: await lireCarnet(caseId),
        });
        const resolvedModel = binding.local
          ? await require('../services/aiService').resolveModel(pool, binding).catch(() => undefined)
          : undefined;
        narrativeModel = (binding.local ? resolvedModel : binding.defaultModel) || null;
        aiNarrative = await reportAi.generateNarrative(caseCtx, resolvedModel, binding);
        narrativeOrigine = origineDuNarratif({ genere: Boolean(aiNarrative) });
        aiNarrativeStatus = 'ok';
        logger.info('[report] AI narrative generated via case provider');
      } catch (aiErr) {
        aiNarrativeStatus = toPublicAiError(aiErr).body.code === 'AI_PROVIDER_FORBIDDEN' ? 'forbidden' : 'error';
        logger.warn('[report] AI narrative generation failed, continuing without AI');
      }
    }

    const checkAnnexItems = (frozen) => {
      removal = removalReport(frozen, annexData, activeSections, modeleRetenu.revisionId);
      if (needsRemovalConfirmation(removal) && annexConfirmation !== removal.annex_items.digest) {
        throw new templatesStore.ErreurModeleStore(409, 'annex_items_unconfirmed',
          'Du contenu retiré reste visible dans cet export : confirmation requise', removal);
      }
    };

    const checkPseudonyms = (frozen) => {
      if (!pseudonyms || !finale) return;
      const hashes = imageHashes(brouillonDepuisEtat(frozen.ydoc).blocs);
      const images = hashes.length;
      const { people } = pseudonyms.audit;
      const digest = crypto.createHash('sha256').update([pseudonyms.audit.digest, ...hashes.sort()].join('\n')).digest('hex');
      if (pseudonymConfirmation?.digest !== digest || pseudonymConfirmation.images !== images) {
        throw new templatesStore.ErreurModeleStore(409, 'pseudonyms_unconfirmed',
          'Les pseudonymes et les images doivent être vérifiés avant une version finale', { digest, people, images });
      }
      pseudonyms.audit.images_confirmed = images;
    };

    if (useDraft && !apercu) {
      let fige;
      try {
        fige = await figerVersionExport(caseId, req.user.id, req.ip, modeleRetenu.revisionId, {
          diffusion, contenu: modeleRetenu.contenu, confirmation: confirmationVerification, target: requested, interim, confirmedIocs: annexData.iocs.filter((i) => i.is_malicious === true), iocAnnex: activeSections.has('iocs'), checkView: (frozen) => { checkAnnexItems(frozen); checkPseudonyms(frozen); },
        });
      } catch (refus) {
        await tracerRefusExport(refus, caseId, diffusion);
        throw refus;
      } finally {
        libererReservation();
      }
      versionExport = {
        id: fige.version.id, numero: fige.version.numero, contentHash: fige.version.content_hash, hashAlgo: fige.version.hash_algo,
        quotaDepasse: fige.version.quota_depasse === true,
        reutilisee: fige.reutilisee === true,
        diffusion: fige.version.diffusion ?? diffusion,
        obligatoiresVides: fige.obligatoiresVides,
        verification: fige.verification,
        creeLe: fige.version.created_at,
        interimNumber: fige.interimNumber,
        interimIocs: fige.interimIocs,
        modificationsExclues: fige.modificationsExclues === true,
      };
      view = fige.view;
      const brVersion = brouillonDepuisEtat(view.ydoc);
      miseEnPage = reglagesMiseEnPage(view.ydoc);
      const texteVersion = narratifRedige(brVersion, SECTIONS_NARRATIF);
      const avecContenu = texteVersion !== null;
      if (avecContenu) {
        aiNarrative = texteVersion;
        narrativeOrigine = origineDuNarratif({ fourni: true, assiste: brVersion.iaUtilisee });
        narrativeModel = typeof brVersion.modeleIa === 'string' ? brVersion.modeleIa : null;
      } else if (brouillonContenu || view.restricted) {
        aiNarrative = null;
        narrativeOrigine = origineDuNarratif({ fourni: false, assiste: brVersion.iaUtilisee });
        narrativeModel = null;
      }
      brouillonRetenu = brVersion;
      brouillonContenu = avecContenu || view.restricted;
    }

    let blocsNarratif;
    if (brouillonContenu) {
      blocsNarratif = {};
      for (const cle of SECTIONS_NARRATIF) blocsNarratif[cle] = brouillonRetenu.blocs[cle] || [];
    } else {
      blocsNarratif = blocsDepuisNarratif(aiNarrative);
    }
    for (const cle of EXTRA_KEYS) if (brouillonRetenu?.blocs[cle]) blocsNarratif[cle] = brouillonRetenu.blocs[cle];
    const noteBlocsBrutes = brouillonRetenu ? (brouillonRetenu.blocs.analyst_note || []) : blocsDepuisNotes(analystNotes);
    for (const cle of view?.hiddenSections ?? []) {
      if (cle in blocsNarratif) blocsNarratif[cle] = [];
      if (cle === 'analyst_note') noteBlocsBrutes.length = 0;
    }
    const distribution = view ? distributionFor(view) : null;
    const saturePost = reserverImages({ ...blocsNarratif, analyst_note: noteBlocsBrutes });
    if (saturePost) {
      libererApercu();
      libererReservation();
      await tracerEchecExport(null, 'rendus_images_satures');
      return repondreLimite(res, saturePost.retryAfter, saturePost);
    }
    const numerotes = numeroterSources({ blocs: { ...blocsNarratif, analyst_note: noteBlocsBrutes } });
    const sources = await resoudreSources(pool, caseId, numerotes.sources);
    const { confiance, sha256: confianceSha256 } = await confianceEffective(pool, modeleRetenu.contenu);
    const mentionsPdf = await resoudreMentionsPourPdf(pool, caseId, numerotes.blocs, undefined, { confiance });
    const blocsAvecLiens = await resoudreLiensPourPdf(pool, caseId, mentionsPdf.blocs);
    const blocsAvecImages = await resoudreImagesPourPdf(pool, caseId, blocsAvecLiens, {
      auditer: (action, details) => auditLog(req.user.id, action, 'case', caseId, details, req.ip),
    });
    const blocsAvecAnalyses = await resoudreAnalysesPourPdf(pool, caseId, blocsAvecImages);
    const { analyst_note: noteBlocs, ...blocsNumerotes } = blocsAvecAnalyses;

    const evidence   = annexData.evidence;
    const highlighted = evidence.filter(e => e.is_highlighted);

    let exportData = {
      pdfInfo: {
        Title: `Rapport Forensique - ${caseData.case_number}`,
        Author: req.user.full_name,
        Subject: caseData.title,
        ...(versionExport ? { Keywords: `version_id=${versionExport.id}; content_hash=${versionExport.contentHash}; hash_algo=${versionExport.hashAlgo}` } : {}),
      },
      caseData,
      evidence,
      highlighted,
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
      aiNarrative,
      blocs: blocsNumerotes,
      ...(brouillonRetenu?.titres ? { sectionTitles: brouillonRetenu.titres } : {}),
      ...(brouillonRetenu?.ordre ? { sectionOrder: brouillonRetenu.ordre } : {}),
      noteBlocs,
      versionExport: versionExport ? {
        id: versionExport.id, numero: versionExport.numero, contentHash: versionExport.contentHash, hashAlgo: versionExport.hashAlgo,
      } : null,
      diffusion,
      ...(versionExport?.interimNumber ? { interimNumber: versionExport.interimNumber } : {}),
      ...(versionExport && versionExport.creeLe ? { maintenant: new Date(versionExport.creeLe) } : {}),
      modeleContenu: modeleRetenu.contenu,
      miseEnPage,
      iaNonValidee: brouillonRetenu ? brouillonRetenu.iaNonValidee : {},
      narrativeOrigine,
      narrativeModel,
      analystNotes: useDraft ? null : analystNotes,
      sources,
      mentionsAnnexe: mentionsPdf.annexe,
      activeSections,
      org, classification, footerText, accentColor,
      generatedBy: req.user.full_name,
      ...(distribution ? { distribution } : {}),
    };
    if (pseudonyms) {
      exportData = { ...exportPseudonyms.pseudonymizeExport(exportData, pseudonyms.replacer), pseudonymized: true };
      const areas = exportPseudonyms.residualNames(exportData, pseudonyms.replacer);
      if (areas.length > 0) {
        const refusal = new templatesStore.ErreurModeleStore(409, 'residual_names', 'Des noms de la table restent dans cet export', { areas });
        await tracerRefusExport(refusal, caseId, diffusion);
        throw refusal;
      }
    }
    const exportNeutralise = preparerExportNeutralise(exportData, { confiance, analysesVerified: pseudonyms !== null });
    const { pdfInfo, ...donneesNeutralisees } = exportNeutralise.donnees;
    neutralisationAudit = {
      regle: 'r1',
      confiance_sha256: confianceSha256,
      exceptions: exportNeutralise.stats.exceptions,
      liens_retires: exportNeutralise.stats.liens_retires,
      indicateurs: exportNeutralise.stats.indicateurs,
    };

    // margin:0 — the renderer manages all layout/pagination manually. A non-zero
    // margin makes pdfkit auto-add pages whenever absolute-positioned content
    // lands below the bottom margin (which exploded the page count and split
    // save/restore pairs).
    const { doc, styleBlocs, personnalise } = ouvrirDocument(modeleRetenu.contenu, {
      ...pdfInfo,
      Creator: `Heimdall DFIR v${APP_VERSION}`,
    });
    const empreintesImages = personnalise ? empreintesLogos(modeleRetenu.contenu) : [];
    const images = empreintesImages.length && modeleRetenu.templateId
      ? await lireLogos(pool, modeleRetenu.templateId, empreintesImages)
      : new Map();

    let stream = null;
    const morceaux = [];
    const empreintePdf = crypto.createHash('sha256');
    if (versionExport && !word) doc.on('data', (morceau) => empreintePdf.update(morceau));
    if (apercu) {
      doc.on('data', (morceau) => morceaux.push(morceau));
      doc.on('error', abandonner);
    } else {
      filePath = path.join(process.env.UPLOAD_DIR || '/app/uploads', `report-${caseData.case_number}-${Date.now()}-${crypto.randomUUID()}.${format}`);
      stream = fs.createWriteStream(filePath, { flags: 'wx' });
      flux = stream;
      stream.on('error', abandonner);
      if (!word) doc.pipe(stream);
    }

    const targetAudit = () => (view ? {
      audience: view.target.audience ?? 'full',
      tlp: view.target.tlp,
      template_revision_id: modeleRetenu.revisionId,
      filtered_content_sha256: view.filteredSha256,
      ...(pseudonyms ? { pseudonyms: pseudonyms.audit } : {}),
      excluded_sections: view.excludedSections,
      removed_sections: view.removedSections,
      emptied_sections: view.emptiedSections,
      removed_passages: view.removedPassages.length,
    } : {});

    const presentation = {
      ...donneesNeutralisees,
      modeleContenu: withPageMargins(exportData.modeleContenu, view ? pageMarginsOf(view.ydoc) : null),
      styleBlocs: { ...styleBlocs, palette: resoudrePalette(modeleRetenu.contenu) },
    };
    const wordFile = word ? await renderWord({ ...presentation, pdfInfo }, { images }) : null;
    const rendu = word ? null : renderReport(doc, {
      ...presentation,
      fabriqueDoc: () => ouvrirDocument(modeleRetenu.contenu, { Title: 'mesure' }).doc,
      images,
    });
    libererImages();
    if (apercu) {
      doc.on('end', async () => {
        try {
          if (distribution) await auditCritical(pool, req.user.id, 'report_preview', 'case', caseId, targetAudit(), req.ip);
          else await auditLog(req.user.id, 'report_preview', 'case', caseId, {}, req.ip);
          const pdf = Buffer.concat(morceaux);
          res.status(200);
          res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': 'inline', 'Cache-Control': 'no-store', 'Content-Length': String(pdf.length) });
          if (brouillonRetenu && brouillonRetenu.modificationsExclues) res.set('X-Avertissement', 'modifications_exclues');
          res.end(pdf);
        } catch (err) {
          await abandonner(err);
        } finally {
          libererApercu();
        }
      });
      doc.end();
      return;
    }
    if (word) {
      empreintePdf.update(wordFile);
      stream.end(wordFile);
    } else doc.end();

    stream.on('finish', async () => {
      try {
      const contenuRapport = JSON.stringify({
        case: caseData,
        evidence_count: evidence.length,
        highlighted_count: highlighted.length,
        analyst_bookmarks: annexData.bookmarks.length,
        analyst_pins: annexData.pins.length,
        analyst_notes: annexData.notes.length,
        ioc_count: annexData.iocs.length,
        mitre_techniques: annexData.mitre.length,
      });
      if (versionExport) {
        const pdfSha256 = empreintePdf.digest('hex');
        const reportResult = await exporterEnTransaction(async (client) => {
          const inseree = await client.query(
            `INSERT INTO reports (case_id, title, content, generated_by, file_path, report_version_id, pdf_sha256,
                                  audience, tlp, template_revision_id, filtered_content_sha256, pseudonymized, pseudonym_digest, interim_number, format)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING *`,
            [caseId, `${versionExport.interimNumber ? `Rapport d'étape ${versionExport.interimNumber}` : 'Rapport'} - ${pseudonyms ? pseudonyms.replacer.replace(caseData.case_number) : caseData.case_number}`, contenuRapport, req.user.id, filePath, versionExport.id, pdfSha256,
              view.target.audience ?? 'full', view.target.tlp, modeleRetenu.revisionId, view.filteredSha256, pseudonyms !== null, pseudonyms?.audit.digest ?? null, versionExport.interimNumber, format]
          );
          let announced = [];
          if (versionExport.interimNumber) {
            announced = await recordInterim(client, {
              caseId, number: versionExport.interimNumber, versionId: versionExport.id, contentHash: versionExport.contentHash, userId: req.user.id, audience: view.target.audience ?? 'full', iocIds: versionExport.interimIocs,
            });
          }
          await auditCritical(client, req.user.id, 'report_export', 'report', inseree.rows[0].id, {
            case_id: caseId,
            report_id: inseree.rows[0].id,
            version_id: versionExport.id,
            version_numero: versionExport.numero,
            format,
            ...targetAudit(),
            ...(removal && needsRemovalConfirmation(removal) ? {
              annex_items: {
                total: removal.annex_items.total,
                digest: removal.annex_items.digest,
                confirmed: true,
                ...(removal.annex_items.incomplete ? { incomplete: true } : {}),
                ids: removal.annex_items.items.map((i) => `${i.type}:${i.id}`),
                ...(removal.repeated_text.total > 0 ? { repeated_text: removal.repeated_text } : {}),
              },
            } : {}),
            diffusion: versionExport.diffusion,
            ...(versionExport.interimNumber ? {
              interim_number: versionExport.interimNumber,
              announced_iocs: { total: announced.length, sha256: crypto.createHash('sha256').update([...announced].sort().join('\n')).digest('hex') },
            } : {}),
            ...(rendu && rendu.logosIgnores && rendu.logosIgnores.length ? { logos_ignores: rendu.logosIgnores } : {}),
            ...(versionExport.verification ? { verification: versionExport.verification } : {}),
            content_hash: versionExport.contentHash,
            hash_algo: versionExport.hashAlgo,
            pdf_sha256: pdfSha256,
            neutralisation: neutralisationAudit,
            ...(versionExport.quotaDepasse ? { quota_depasse: true } : {}),
            ...(versionExport.reutilisee ? { version_reutilisee: true } : {}),
            ...(versionExport.modificationsExclues ? { modifications_non_enregistrees_exclues: true } : {}),
          }, req.ip);
          return inseree;
        });
        exportTermine = true;
        return res.json({
          report: reportResult.rows[0],
          download_url: `/api/reports/download/${reportResult.rows[0].id}`,
          filename: nomTelechargement(reportResult.rows[0], caseData.case_number, versionExport.numero),
          ai_narrative_status: aiNarrativeStatus,
          version: { id: versionExport.id, numero: versionExport.numero, content_hash: versionExport.contentHash, diffusion: versionExport.diffusion, ...(versionExport.interimNumber ? { interim_number: versionExport.interimNumber } : {}) },
          ...(versionExport.modificationsExclues ? { avertissement: 'modifications_exclues' } : {}),
          ...(versionExport.obligatoiresVides.length ? { sections_obligatoires_vides: versionExport.obligatoiresVides } : {}),
        });
      }
      const reportResult = await pool.query(
        `INSERT INTO reports (case_id, title, content, generated_by, file_path)
         VALUES ($1, $2, $3, $4, $5) RETURNING *`,
        [caseId, `Rapport - ${caseData.case_number}`, contenuRapport, req.user.id, filePath]
      );

      await auditLog(req.user.id, 'generate_report', 'report', reportResult.rows[0].id, { case_number: caseData.case_number, template_revision_id: modeleRetenu.revisionId, neutralisation: neutralisationAudit }, req.ip);

      res.json({
        report: reportResult.rows[0],
        download_url: `/api/reports/download/${reportResult.rows[0].id}`,
        ai_narrative_status: aiNarrativeStatus
      });
      } catch (err) {
        await abandonner(err);
      }
    });
  } catch (err) {
    libererApercu();
    libererReservation();
    if (filePath) return abandonner(err);
    await tracerEchecExport(err);
    if (err instanceof TlpBelowReportError || err instanceof InterimError || (templatesStore.ErreurModeleStore && err instanceof templatesStore.ErreurModeleStore)) {
      if (!res.headersSent) res.status(err.status).json({ error: err.message, code: err.code, ...(err.details ? { details: err.details } : {}) });
      return undefined;
    }
    if (err && err.code === 'quota') {
      if (!res.headersSent) res.status(507).json({ error: err.message, code: 'quota' });
      return undefined;
    }
    if (err && err.code === 'versions_max') {
      if (!res.headersSent) res.status(409).json({ error: err.message, code: 'versions_max' });
      return undefined;
    }
    logger.error('Report generation error:', err);
    if (!res.headersSent) res.status(500).json({ error: 'Erreur génération rapport' });
  } finally {
    libererReservation();
  }
});

router.get('/download/:id', authenticate, async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM reports WHERE id = $1', [req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ error: 'Rapport non trouvé' });

    const report = result.rows[0];
    let autorise;
    try {
      autorise = await canAccessCase(req.user, report.case_id);
    } catch (_e) {
      return res.status(500).json({ error: "Erreur de contrôle d'accès." });
    }
    if (!autorise) {
      await auditLog(req.user.id, 'download_report_denied', 'report', req.params.id, { case_id: report.case_id }, req.ip);
      return res.status(403).json({ error: 'Accès refusé : ce cas ne vous est pas attribué.' });
    }

    let racine;
    let cible;
    try {
      racine = await fs.promises.realpath(path.resolve(process.env.UPLOAD_DIR || '/app/uploads'));
      cible = await fs.promises.realpath(path.resolve(String(report.file_path || '')));
    } catch (_e) {
      return res.status(404).json({ error: 'Fichier non trouvé' });
    }
    if (!cible.startsWith(racine + path.sep)) {
      return res.status(404).json({ error: 'Fichier non trouvé' });
    }

    let filename = `${report.title}.${report.format === 'docx' ? 'docx' : 'pdf'}`;
    if (report.pseudonymized || report.tlp || (report.audience && report.audience !== 'full')) {
      const named = await pool.query(
        'SELECT c.case_number, v.numero FROM report_versions v JOIN cases c ON c.id = v.case_id WHERE v.id = $1',
        [report.report_version_id],
      );
      filename = nomTelechargement(report, named.rows[0]?.case_number, named.rows[0]?.numero);
    }

    if (report.pdf_sha256) {
      const poignee = await fs.promises.open(cible, 'r');
      try {
        const { size } = await poignee.stat();
        const empreinteCalculee = crypto.createHash('sha256');
        await new Promise((resolve, reject) => {
          const lecture = poignee.createReadStream({ start: 0, autoClose: false, emitClose: false });
          lecture.on('data', (morceau) => empreinteCalculee.update(morceau));
          lecture.on('end', resolve);
          lecture.on('error', reject);
        });
        const empreinte = empreinteCalculee.digest('hex');
        if (empreinte !== String(report.pdf_sha256).toLowerCase()) {
          await auditCritical(pool, req.user.id, 'download_report_hash_mismatch', 'report', req.params.id, {
            case_id: report.case_id, pdf_sha256_attendu: report.pdf_sha256, pdf_sha256_calcule: empreinte,
          }, req.ip);
          return res.status(409).json({ error: 'Intégrité non vérifiée : le fichier ne correspond plus à son empreinte.', code: 'pdf_altere' });
        }
        await auditCritical(pool, req.user.id, 'download_report', 'report', req.params.id,
          { title: report.title, case_id: report.case_id, pdf_sha256: empreinte, version_id: report.report_version_id, format: report.format }, req.ip);
        res.set({ 'Content-Type': report.format === 'docx' ? DOCX_MIME : 'application/pdf', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Content-Length': String(size) });
        res.attachment(filename);
        await new Promise((resolve, reject) => {
          const envoi = poignee.createReadStream({ start: 0, end: size - 1, autoClose: false, emitClose: false });
          envoi.on('error', reject);
          res.on('close', resolve);
          res.on('finish', resolve);
          envoi.pipe(res);
        });
        return undefined;
      } finally {
        await poignee.close().catch(() => {});
      }
    }
    await auditCritical(pool, req.user.id, 'download_report', 'report', req.params.id,
      { title: report.title, case_id: report.case_id }, req.ip);
    res.download(cible, filename);
  } catch (err) {
    if (res.headersSent) return res.destroy();
    res.status(500).json({ error: 'Erreur téléchargement' });
  }
});

router.get('/:caseId', authenticate, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT r.*, u.full_name as generated_by_name, v.diffusion
      FROM reports r LEFT JOIN users u ON r.generated_by = u.id
      LEFT JOIN report_versions v ON v.id = r.report_version_id AND v.case_id = r.case_id
      WHERE r.case_id = $1 ORDER BY r.created_at DESC
    `, [req.params.caseId]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

module.exports = router;
