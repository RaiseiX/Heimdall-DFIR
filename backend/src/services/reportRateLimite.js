const LIMITE_HORAIRE = 20;
const ATTENTE_CONCURRENCE_S = 5;
const enVol = new Map();
const LIMITE_APERCUS_IMAGES = 60;
const FENETRE_APERCUS_MS = 60 * 60 * 1000;
const RENDUS_IMAGES_MAX = 2;
const apercusImages = new Map();
let rendusImages = 0;

function reserverRenduImages(userId, { apercu = false, maintenant = Date.now() } = {}) {
  if (rendusImages >= RENDUS_IMAGES_MAX) {
    return { ok: false, retryAfter: ATTENTE_CONCURRENCE_S, code: 'rendus_images_satures', message: 'Trop de rendus avec images en cours, réessayer dans quelques secondes.' };
  }
  if (apercu) {
    const recents = (apercusImages.get(userId) ?? []).filter((t) => t > maintenant - FENETRE_APERCUS_MS);
    if (recents.length >= LIMITE_APERCUS_IMAGES) {
      apercusImages.set(userId, recents);
      const attente = Math.ceil((recents[0] + FENETRE_APERCUS_MS - maintenant) / 1000);
      return { ok: false, retryAfter: Math.max(1, attente), code: 'limite_horaire_apercus_images', message: `Limite atteinte : ${LIMITE_APERCUS_IMAGES} aperçus avec images par heure.` };
    }
    recents.push(maintenant);
    apercusImages.set(userId, recents);
  }
  rendusImages += 1;
  let libere = false;
  return {
    ok: true,
    liberer() {
      if (libere) return;
      libere = true;
      rendusImages = Math.max(0, rendusImages - 1);
    },
  };
}

function reinitialiserRendusImages() {
  apercusImages.clear();
  rendusImages = 0;
}

async function reserverVersionLourde(db, userId) {
  const { rows } = await db.query(
    `SELECT EXTRACT(EPOCH FROM (e.t + interval '1 hour' - now()))::float AS reste
     FROM (
       SELECT created_at AS t FROM report_versions
        WHERE created_by = $1 AND nature IN ('export', 'restauration') AND created_at > now() - interval '1 hour'
       UNION ALL
       SELECT r.created_at AS t FROM reports r JOIN report_versions v ON v.id = r.report_version_id
        WHERE r.generated_by = $1 AND r.created_at > now() - interval '1 hour'
          AND NOT (
            v.created_by = $1 AND v.nature = 'export' AND v.created_at > now() - interval '1 hour'
            AND NOT EXISTS (
              SELECT 1 FROM reports r0
               WHERE r0.report_version_id = r.report_version_id AND (r0.created_at, r0.id) < (r.created_at, r.id)
            )
          )
       UNION ALL
       SELECT created_at AS t FROM report_packages WHERE created_by = $1 AND created_at > now() - interval '1 hour'
       UNION ALL
       SELECT created_at AS t FROM audit_log
        WHERE user_id = $1 AND action = 'report_package_downloaded' AND created_at > now() - interval '1 hour'
     ) e
     ORDER BY e.t ASC LIMIT 500`,
    [userId],
  );
  const actifs = enVol.get(userId) ?? 0;
  const total = rows.length + actifs;
  if (total >= LIMITE_HORAIRE) {
    const index = rows.length - LIMITE_HORAIRE;
    const attente = index >= 0 ? Math.ceil(rows[index].reste) : ATTENTE_CONCURRENCE_S;
    return { ok: false, retryAfter: Math.max(1, attente) };
  }
  enVol.set(userId, actifs + 1);
  let libere = false;
  return {
    ok: true,
    liberer() {
      if (libere) return;
      libere = true;
      const reste = (enVol.get(userId) ?? 1) - 1;
      if (reste <= 0) enVol.delete(userId);
      else enVol.set(userId, reste);
    },
  };
}

function repondreLimite(res, retryAfter, refus) {
  res.set('Retry-After', String(retryAfter));
  return res.status(429).json({
    error: (refus && refus.message) || 'Limite atteinte : 20 exports ou restaurations par heure.',
    code: (refus && refus.code) || 'limite_horaire',
    retry_after: retryAfter,
  });
}

module.exports = {
  LIMITE_HORAIRE, LIMITE_APERCUS_IMAGES, RENDUS_IMAGES_MAX, reserverVersionLourde, reserverRenduImages, reinitialiserRendusImages, repondreLimite,
};
