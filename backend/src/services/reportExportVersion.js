const { auditCritical } = require('../middleware/auth');
const reportDocs = require('./reportDocRegistry');
const templatesStore = require('./reportTemplatesStore');
const renduModele = require('./reportRenduModele');
const { brouillonDepuisEtat } = require('./reportBrouillonEtat');
const { SECTIONS_NARRATIF } = require('./reportDraftMigration');
const { EXTRA_KEYS } = require('./reportCustomSections');
const { filterForExport } = require('./reportExportTarget');
const { getApprovedRevision } = require('./reportAudienceTemplates');
const { announcedIocs, requireInterim, requireSafeSection } = require('./reportInterim');
const { creerVersion, hashDepuisYdoc, verrouillerVersions } = require('./reportHistoryStore');
const { HASH_ALGO } = require('./reportCanonique');
const { resumerBorne, reste, compteurs, targetDigest } = require('./reportVerificationFinale');
const { verifierCoherenceApprobation } = require('./reportRevue');
const { preuvesCitees } = require('./reportLiensPdf');
const { attribuerNumeros } = require('./reportPieces');

const { verifierDiffusion } = renduModele;

async function figerVersionExport(pool, caseId, userId, ip, templateRevisionId = null, options = {}) {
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

module.exports = { figerVersionExport };
