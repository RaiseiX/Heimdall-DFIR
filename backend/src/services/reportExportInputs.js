const templatesStore = require('./reportTemplatesStore');
const { createReplacer } = require('./reportPseudonyms');
const { readTable, readSummary } = require('./reportPseudonymStore');

async function loadExportCase(pool, caseId) {
  const { rows } = await pool.query(`
      SELECT c.*, u.full_name as investigator_name
      FROM cases c LEFT JOIN users u ON c.investigator_id = u.id
      WHERE c.id = $1
    `, [caseId]);
  return rows[0] ?? null;
}

async function loadExportPseudonyms(pool, caseId, { target, pseudonymize, pseudonymChoiceMade }) {
  if (!pseudonymChoiceMade && ['executive', 'technical'].includes(target.audience)) {
    const { people } = await readSummary(pool, caseId);
    if (people > 0) {
      throw new templatesStore.ErreurModeleStore(409, 'pseudonym_choice_required', 'La table des pseudonymes contient des personnes : indiquez si les noms sont remplacés');
    }
  }
  if (!pseudonymize) return null;
  const { people, entries, digest } = await readTable(pool, caseId);
  const listed = people.filter((p) => p.terms.length > 0).length;
  if (listed === 0) throw new templatesStore.ErreurModeleStore(409, 'pseudonyms_empty', 'La table des pseudonymes est vide');
  return { replacer: createReplacer(entries), audit: { people: listed, digest } };
}

module.exports = { loadExportCase, loadExportPseudonyms };
