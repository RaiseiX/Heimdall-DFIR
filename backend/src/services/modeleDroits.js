'use strict';

const ROLES_EDITION = new Set(['team_lead', 'admin']);

const REQUETE = `SELECT u.role, u.is_active, u.deleted_at, t.origine, t.archive_le
  FROM users u CROSS JOIN report_templates t
  WHERE u.id = $1 AND t.id = $2`;

function creerDroits(pool) {
  const enVol = new Map();

  async function interroger(userId, templateId) {
    const { rows } = await pool.query(REQUETE, [userId, templateId]);
    const l = rows[0];
    if (!l) return { existe: false, edition: false };
    const edition = ROLES_EDITION.has(l.role)
      && l.is_active === true
      && (l.deleted_at === null || l.deleted_at === undefined)
      && l.origine !== 'integre'
      && (l.archive_le === null || l.archive_le === undefined);
    return { existe: true, edition };
  }

  function lire(userId, templateId) {
    const cle = `${userId}:${templateId}`;
    let promesse = enVol.get(cle);
    if (!promesse) {
      promesse = interroger(userId, templateId).finally(() => { enVol.delete(cle); });
      enVol.set(cle, promesse);
    }
    return promesse;
  }

  return { lire };
}

module.exports = { creerDroits, ROLES_EDITION };
