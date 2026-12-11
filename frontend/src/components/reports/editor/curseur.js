export const NB_TEINTES = 8;
const NOM_MAX = 64;

export function teinteSure(user) {
  const t = user ? user.teinte : undefined;
  return Number.isInteger(t) && t >= 0 && t < NB_TEINTES ? t : 0;
}

export function nomSur(user) {
  return user && typeof user.nom === 'string' ? user.nom.slice(0, NOM_MAX) : '';
}

export function creerCurseur(user) {
  const curseur = document.createElement('span');
  curseur.className = `fl-curseur fl-curseur-${teinteSure(user)}`;
  const nom = document.createElement('span');
  nom.className = 'fl-curseur-nom';
  nom.textContent = nomSur(user);
  curseur.appendChild(nom);
  return curseur;
}

export function creerSelection(user) {
  return { class: `fl-selection-distante fl-selection-${teinteSure(user)}` };
}
