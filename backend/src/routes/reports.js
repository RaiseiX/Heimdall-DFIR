const express = require('express');
const APP_VERSION = require('../../package.json').version;
const { renderReport } = require('../services/reportRenderer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { pool } = require('../config/database');
const { authenticate, auditLog, auditCritical } = require('../middleware/auth');
const { caseAccessParam, canAccessCase } = require('../middleware/caseAccess');
const { contientImages } = require('../services/reportImages');
const { loadAnnexData } = require('../services/reportExportData');
const { filterForExport, exportFilename, needsRemovalConfirmation, TlpBelowReportError } = require('../services/reportExportTarget');
const reportDocs = require('../services/reportDocRegistry');
const { InterimError, recordInterim } = require('../services/reportInterim');
const { reglagesMiseEnPage } = require('../services/reportCanonique');
const { pageMarginsOf, withPageMargins } = require('../services/reportPageMargins');
const { reserverVersionLourde, reserverRenduImages, repondreLimite } = require('../services/reportRateLimite');
require('../services/reportCommentaires');
const { reconcilierParDossier } = require('../services/reportExportOrphelins');
const { produireNarratif, ErreurNarratif } = require('../services/reportAiDraft');
const templatesStore = require('../services/reportTemplatesStore');
const { ouvrirDocument, empreintesLogos } = require('../services/reportApercuModele');
const { resoudrePalette } = require('../services/reportStyle');
const { lireLogos } = require('../services/reportTemplateAssets');
const { renderWord, DOCX_MIME } = require('../services/reportWord');
const { parseExportRequest } = require('../services/reportExportRequest');
const { choisirModeleExport, modeleDuPublic, exportPresentation } = require('../services/reportExportTemplate');
const { loadExportCase, loadExportPseudonyms } = require('../services/reportExportInputs');
const { narrativeOf, generateNarrative, narrativeOfVersion, narrativeBlocks } = require('../services/reportExportNarrative');
const { figerVersionExport } = require('../services/reportExportVersion');
const { checkRemovedItems, checkPseudonyms, buildExportContent } = require('../services/reportExportContent');

const apercusEnCours = new Set();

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
    const parsed = parseExportRequest(req.body);
    if (parsed.refusal) return res.status(400).json(parsed.refusal);
    const { preview: apercu, diffusion, format, interim } = parsed.options;
    requested = parsed.options.target;
    const word = format === 'docx';
    const finale = diffusion === 'finale';
    if (apercu) {
      if (apercusEnCours.has(req.user.id)) return res.status(429).json({ error: 'Aperçu déjà en cours' });
      apercusEnCours.add(req.user.id);
      cleApercu = req.user.id;
      res.once('close', libererApercu);
    }

    const modeleRetenu = requested.targeted
      ? await modeleDuPublic(pool, caseId, requested.audience)
      : await choisirModeleExport(pool, caseId, req.body.templateId, req.user);
    if (!modeleRetenu) return res.status(404).json({ error: 'Template non trouvé', code: 'modele_introuvable' });
    const presentation = exportPresentation(modeleRetenu.config, req.body, { overridable: !finale && !requested.targeted });
    const { activeSections } = presentation;
    const useAI = (apercu || finale || requested.targeted) ? false : (req.body.use_ai ?? (modeleRetenu.config?.use_ai !== false));

    if (!apercu) {
      reconcilierParDossier(pool, caseId);
      const reserve = await reserverVersionLourde(pool, req.user.id);
      if (!reserve.ok) return repondreLimite(res, reserve.retryAfter);
      reservation = reserve;
    }

    const caseData = await loadExportCase(pool, caseId);
    if (!caseData) return res.status(404).json({ error: 'Cas non trouvé' });
    const pseudonyms = await loadExportPseudonyms(pool, caseId, parsed.options);
    const annexData = await loadAnnexData(pool, caseId);

    const gele = await reportDocs.geler(pool, caseId);
    let view = filterForExport(gele.ydoc, requested);
    let narrative = narrativeOf(view);
    const saturePre = reserverImages(narrative.draft.blocs);
    if (saturePre) {
      libererApercu();
      return repondreLimite(res, saturePre.retryAfter, saturePre);
    }
    // The AI writes from the whole case, so it never replaces content the filter removed.
    if (!narrative.written && useAI) {
      narrative = await generateNarrative(pool, narrative, { caseId, userId: req.user.id, ip: req.ip, caseData, annexData });
    }

    let miseEnPage = narrative.draft.miseEnPage || null;
    if (!apercu) {
      let fige;
      try {
        fige = await figerVersionExport(pool, caseId, req.user.id, req.ip, modeleRetenu.revisionId, {
          diffusion,
          contenu: modeleRetenu.contenu,
          confirmation: parsed.options.verificationConfirmation,
          target: requested,
          interim,
          confirmedIocs: annexData.iocs.filter((ioc) => ioc.is_malicious === true),
          iocAnnex: activeSections.has('iocs'),
          checkView: (frozen) => {
            removal = checkRemovedItems(frozen, {
              annexData, activeSections, revisionId: modeleRetenu.revisionId, confirmation: parsed.options.annexConfirmation,
            });
            if (pseudonyms && finale) pseudonyms.audit.images_confirmed = checkPseudonyms(frozen, pseudonyms.audit, parsed.options.pseudonymConfirmation);
          },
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
      narrative = narrativeOfVersion(view, narrative);
      miseEnPage = reglagesMiseEnPage(view.ydoc);
    }

    const blocs = narrativeBlocks(narrative, view.hiddenSections);
    const saturePost = reserverImages(blocs);
    if (saturePost) {
      libererApercu();
      await tracerEchecExport(null, 'rendus_images_satures');
      return repondreLimite(res, saturePost.retryAfter, saturePost);
    }
    let built;
    try {
      built = await buildExportContent(pool, {
        caseId, caseData, annexData, template: modeleRetenu, presentation, narrative, blocks: blocs, view, version: versionExport, diffusion,
        layout: miseEnPage, pseudonyms, author: req.user.full_name,
        audit: (action, details) => auditLog(req.user.id, action, 'case', caseId, details, req.ip),
      });
    } catch (refus) {
      if (refus?.code === 'residual_names') await tracerRefusExport(refus, caseId, diffusion);
      throw refus;
    }

    // margin:0 — the renderer manages all layout/pagination manually. A non-zero
    // margin makes pdfkit auto-add pages whenever absolute-positioned content
    // lands below the bottom margin (which exploded the page count and split
    // save/restore pairs).
    const { doc, styleBlocs, personnalise } = ouvrirDocument(modeleRetenu.contenu, {
      ...built.pdfInfo,
      Creator: `Heimdall DFIR v${APP_VERSION}`,
    });
    const empreintesImages = personnalise ? empreintesLogos(modeleRetenu.contenu) : [];
    const images = empreintesImages.length && modeleRetenu.templateId
      ? await lireLogos(pool, modeleRetenu.templateId, empreintesImages)
      : new Map();

    let stream = null;
    const morceaux = [];
    const empreintePdf = crypto.createHash('sha256');
    if (!apercu && !word) doc.on('data', (morceau) => empreintePdf.update(morceau));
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

    const targetAudit = () => ({
      audience: view.target.audience ?? 'full',
      tlp: view.target.tlp,
      template_revision_id: modeleRetenu.revisionId,
      filtered_content_sha256: view.filteredSha256,
      ...(pseudonyms ? { pseudonyms: pseudonyms.audit } : {}),
      excluded_sections: view.excludedSections,
      removed_sections: view.removedSections,
      emptied_sections: view.emptiedSections,
      removed_passages: view.removedPassages.length,
    });

    const donnees = {
      ...built.content,
      modeleContenu: withPageMargins(built.templateContent, pageMarginsOf(view.ydoc)),
      styleBlocs: { ...styleBlocs, palette: resoudrePalette(modeleRetenu.contenu) },
    };
    const wordFile = word ? await renderWord({ ...donnees, pdfInfo: built.pdfInfo }, { images }) : null;
    const rendu = word ? null : renderReport(doc, {
      ...donnees,
      fabriqueDoc: () => ouvrirDocument(modeleRetenu.contenu, { Title: 'mesure' }).doc,
      images,
    });
    libererImages();
    if (apercu) {
      doc.on('end', async () => {
        try {
          if (built.distribution) await auditCritical(pool, req.user.id, 'report_preview', 'case', caseId, targetAudit(), req.ip);
          else await auditLog(req.user.id, 'report_preview', 'case', caseId, {}, req.ip);
          const pdf = Buffer.concat(morceaux);
          res.status(200);
          res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': 'inline', 'Cache-Control': 'no-store', 'Content-Length': String(pdf.length) });
          if (gele.modificationsExclues === true) res.set('X-Avertissement', 'modifications_exclues');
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
        evidence_count: annexData.evidence.length,
        highlighted_count: annexData.evidence.filter((e) => e.is_highlighted).length,
        analyst_bookmarks: annexData.bookmarks.length,
        analyst_pins: annexData.pins.length,
        analyst_notes: annexData.notes.length,
        ioc_count: annexData.iocs.length,
        mitre_techniques: annexData.mitre.length,
      });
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
          neutralisation: built.defangAudit,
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
        ai_narrative_status: narrative.aiStatus,
        version: { id: versionExport.id, numero: versionExport.numero, content_hash: versionExport.contentHash, diffusion: versionExport.diffusion, ...(versionExport.interimNumber ? { interim_number: versionExport.interimNumber } : {}) },
        ...(versionExport.modificationsExclues ? { avertissement: 'modifications_exclues' } : {}),
        ...(versionExport.obligatoiresVides.length ? { sections_obligatoires_vides: versionExport.obligatoiresVides } : {}),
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
