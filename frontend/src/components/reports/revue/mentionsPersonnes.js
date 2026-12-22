export const MENTIONS_MAX = 20;
export const REQUETE_MAX = 80;

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const MOT = '\\p{L}\\p{N}_';

export function segmenterCorps(corps) {
  if (typeof corps !== 'string' || corps === '') return [];
  const motif = new RegExp(`<@(${UUID})>`, 'g');
  const segments = [];
  let dernier = 0;
  for (const m of corps.matchAll(motif)) {
    if (m.index > dernier) segments.push({ type: 'texte', texte: corps.slice(dernier, m.index) });
    segments.push({ type: 'mention', id: m[1] });
    dernier = m.index + m[0].length;
  }
  if (dernier < corps.length) segments.push({ type: 'texte', texte: corps.slice(dernier) });
  return segments;
}

export function lireRequeteMention(valeur, curseur) {
  if (typeof valeur !== 'string' || !Number.isInteger(curseur) || curseur < 1 || curseur > valeur.length) return null;
  const avant = valeur.slice(0, curseur);
  const debut = avant.lastIndexOf('@');
  if (debut < 0) return null;
  if (debut > 0 && !/\s/.test(avant[debut - 1])) return null;
  const requete = avant.slice(debut + 1);
  if (requete.length > REQUETE_MAX || /[\s<>@]/.test(requete)) return null;
  return { debut, requete };
}

export function appliquerChoix(valeur, lu, nom) {
  const fin = lu.debut + 1 + lu.requete.length;
  const apres = valeur.slice(fin);
  const insere = `@${nom}${/^\s/.test(apres) ? '' : ' '}`;
  const prefixe = valeur.slice(0, lu.debut) + `@${nom} `;
  return { valeur: valeur.slice(0, lu.debut) + insere + apres, curseur: prefixe.length };
}

export function etiquetteUnique(personne, table) {
  const base = `@${personne.nom}`;
  const pris = table.find((l) => l.label === base);
  if (!pris || pris.id === personne.id) return base;
  return `@${personne.nom} (${personne.username})`;
}

const echapper = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function versJetons(texte, table) {
  if (typeof texte !== 'string' || !Array.isArray(table) || table.length === 0) return texte;
  const labels = [...new Set(table.map((l) => l.label))].sort((a, b) => b.length - a.length);
  const parLabel = new Map(table.map((l) => [l.label, l.id]));
  const motif = new RegExp(`(?<![${MOT}])(${labels.map(echapper).join('|')})(?![${MOT}-])`, 'gu');
  return texte.replace(motif, (m) => `<@${parLabel.get(m)}>`);
}

export function depuisJetons(corps, resoudre, inconnue) {
  const table = [];
  const parId = new Map();
  let inconnus = 0;
  const etiquette = (id) => {
    if (parId.has(id)) return parId.get(id);
    const personne = resoudre(id);
    let label;
    if (personne && personne.nom) {
      label = etiquetteUnique({ id, nom: personne.nom, username: personne.username || id.slice(0, 8) }, table);
    } else {
      inconnus += 1;
      label = inconnus === 1 ? `@${inconnue}` : `@${inconnue} ${inconnus}`;
    }
    parId.set(id, label);
    table.push({ label, id });
    return label;
  };
  const texte = segmenterCorps(corps).map((s) => (s.type === 'texte' ? s.texte : etiquette(s.id))).join('');
  return { texte, table };
}
