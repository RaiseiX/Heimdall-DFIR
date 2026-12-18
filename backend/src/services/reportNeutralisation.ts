const SCHEMA_RE = /^([a-z][a-z0-9+.-]*):\/\//i;
const NOM_NEUTRALISE_RE = /\[\.\][^.]*$/;
const V6_NEUTRALISE_RE = /\[:\][^:]*$/;
const CROCHETS_RE = /^\[(.*)\](:\d*)?$/;

function dernier(texte: string, car: string, remplacement: string): string {
  const i = texte.lastIndexOf(car);
  return i < 0 ? texte : texte.slice(0, i) + remplacement + texte.slice(i + 1);
}

function neutraliserNom(nom: string): string {
  return NOM_NEUTRALISE_RE.test(nom) ? nom : dernier(nom, '.', '[.]');
}

function neutraliserV6(adresse: string): string {
  return V6_NEUTRALISE_RE.test(adresse) ? adresse : dernier(adresse, ':', '[:]');
}

function neutraliserHote(hote: string): string {
  const crochets = CROCHETS_RE.exec(hote);
  if (crochets) return `[${neutraliserV6(crochets[1])}]${crochets[2] ?? ''}`;
  const deuxPoints = hote.split(':').length - 1;
  if (deuxPoints === 0) return neutraliserNom(hote);
  if (deuxPoints === 1) {
    const i = hote.indexOf(':');
    return neutraliserNom(hote.slice(0, i)) + hote.slice(i);
  }
  return neutraliserV6(hote);
}

function neutraliserUrl(valeur: string): string {
  const m = SCHEMA_RE.exec(valeur);
  let prefixe = '';
  let reste = valeur;
  if (m) {
    let schema = m[1];
    const bas = schema.toLowerCase();
    if (bas === 'http' || bas === 'https') schema = 'hxx' + bas.slice(3);
    prefixe = `${schema}://`;
    reste = valeur.slice(m[0].length);
  }
  const fin = reste.search(/[/?#]/);
  const autorite = fin < 0 ? reste : reste.slice(0, fin);
  const suite = fin < 0 ? '' : reste.slice(fin);
  const arobase = autorite.lastIndexOf('@');
  const identite = arobase < 0 ? '' : autorite.slice(0, arobase + 1);
  const hote = arobase < 0 ? autorite : autorite.slice(arobase + 1);
  return `${prefixe}${identite}${neutraliserHote(hote)}${suite}`;
}

export function neutraliserIoc(type: string, valeur: unknown): string {
  const texte = valeur === undefined || valeur === null ? '' : String(valeur);
  switch (type) {
    case 'ip':
      return neutraliserHote(texte);
    case 'domain':
      return neutraliserNom(texte);
    case 'url':
      return neutraliserUrl(texte);
    default:
      return texte;
  }
}
