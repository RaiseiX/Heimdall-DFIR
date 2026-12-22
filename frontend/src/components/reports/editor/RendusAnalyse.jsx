const liste = (v) => Array.isArray(v);
const objet = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const entier = (v) => typeof v === 'number' && Number.isFinite(v);

const chaine = (v) => typeof v === 'string';
const chaineOuNul = (v) => v === null || v === undefined || typeof v === 'string';

const matriceLisible = (c) => liste(c.constats) && c.constats.every((x) => objet(x) && entier(x.gravite) && entier(x.impact) && entier(x.score) && chaine(x.libelle) && chaine(x.bande));

const attackLisible = (c) => liste(c.confirmees) && liste(c.detections)
  && c.confirmees.every((x) => objet(x) && chaine(x.techniqueId) && entier(x.evenements) && chaineOuNul(x.nom) && chaineOuNul(x.tactique))
  && c.detections.every((x) => objet(x) && chaine(x.techniqueId) && entier(x.nombre) && chaineOuNul(x.origine));

const chronologieLisible = (c) => liste(c.lignes) && entier(c.total) && entier(c.affichees)
  && c.lignes.every((l) => objet(l) && chaineOuNul(l.horodatage) && chaineOuNul(l.hote) && chaineOuNul(l.utilisateur) && chaineOuNul(l.description) && chaineOuNul(l.source));

const serieLisible = (v) => liste(v) && v.every((x) => objet(x) && chaine(x.niveau) && entier(x.nombre));

const graphiqueLisible = (c) => objet(c.niveaux) && serieLisible(c.niveaux.sigma) && serieLisible(c.niveaux.hayabusa)
  && objet(c.ioc) && liste(c.ioc.histogramme) && c.ioc.histogramme.every((h) => objet(h) && entier(h.gravite) && entier(h.nombre));

export function contenuLisible(type, c) {
  if (!objet(c)) return false;
  if (type === 'matrice_risque') return matriceLisible(c);
  if (type === 'attack') return attackLisible(c);
  if (type === 'chronologie') return chronologieLisible(c);
  if (type === 'graphique') return graphiqueLisible(c);
  return false;
}

export const TACTIQUES = [
  'reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'defense-evasion',
  'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact',
];

export const slugTactique = (libelle) => {
  const slug = String(libelle || '').trim().toLowerCase().replace(/[\s_]+/g, '-');
  return TACTIQUES.includes(slug) ? slug : 'autre';
};

const BANDES_ORDRE = ['faible', 'modéré', 'élevé', 'critique'];
const bandeValide = (b) => (BANDES_ORDRE.includes(b) ? b : 'faible');

function formatHorodatage(iso) {
  if (typeof iso !== 'string' || iso.length < 19) return '';
  const ms = iso.length >= 23 && iso.slice(19, 23) !== '.000' ? iso.slice(19, 23) : '';
  return `${iso.slice(0, 10)} ${iso.slice(11, 19)}${ms}`;
}

export function MatriceRisque({ contenu, k, releveLe }) {
  const cases = new Map();
  for (const c of contenu.constats) {
    const cle = `${c.gravite}-${c.impact}`;
    const courant = cases.get(cle);
    if (courant) courant.n += 1;
    else cases.set(cle, { n: 1, bande: bandeValide(c.bande) });
  }
  const graves = [5, 4, 3, 2, 1];
  const impacts = [1, 2, 3, 4, 5];
  const auteur = typeof contenu.auteur === 'string' && contenu.auteur ? contenu.auteur : null;
  const jour = typeof releveLe === 'string' ? releveLe.slice(0, 10) : '';
  return (
    <>
      <table className="fl-an-grille">
        <caption className="sr-only">{k('matrice_grille')}</caption>
        <thead>
          <tr>
            <td className="fl-an-vide" colSpan={2} />
            <th scope="colgroup" colSpan={5} className="fl-an-axe">{k('impact')}</th>
          </tr>
        </thead>
        <tbody>
          {graves.map((g, ligne) => (
            <tr key={g}>
              {ligne === 0 && <th scope="rowgroup" rowSpan={5} className="fl-an-axe fl-an-axe-v">{k('gravite')}</th>}
              <th scope="row" className="fl-an-tic">{g}</th>
              {impacts.map((i) => {
                const c = cases.get(`${g}-${i}`);
                return (
                  <td key={i} data-g={g} data-i={i} data-bande={c ? c.bande : undefined}>
                    {c && <span className="sr-only">{k('matrice_case', { gravite: g, impact: i, bande: c.bande })}</span>}
                    {c ? c.n : null}
                  </td>
                );
              })}
            </tr>
          ))}
          <tr>
            <td className="fl-an-vide" colSpan={2} />
            {impacts.map((i) => <th key={i} scope="col" className="fl-an-tic">{i}</th>)}
          </tr>
        </tbody>
      </table>
      <p className="fl-an-legende">{k('matrice_legende', { auteur: auteur || k('auteur_inconnu'), date: jour })}</p>
      <table className="fl-an-table">
        <thead>
          <tr>
            <th scope="col">{k('col_constat')}</th>
            <th scope="col" className="fl-an-num">{k('gravite')}</th>
            <th scope="col" className="fl-an-num">{k('impact')}</th>
            <th scope="col">{k('col_score')}</th>
          </tr>
        </thead>
        <tbody>
          {contenu.constats.map((c, i) => (
            <tr key={i}>
              <td>{c.libelle}</td>
              <td className="fl-an-num">{c.gravite}</td>
              <td className="fl-an-num">{c.impact}</td>
              <td>{`${c.score} · ${c.bande}`}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

const ORIGINE_CLE = { etiquette: 'origine_etiquette', sigma: 'origine_sigma', hayabusa: 'origine_hayabusa' };

export function regrouperAttack(contenu) {
  const colonnes = new Map();
  const colonne = (slug) => {
    if (!colonnes.has(slug)) colonnes.set(slug, { confirmees: [], detections: [] });
    return colonnes.get(slug);
  };
  const tactiqueDe = new Map();
  for (const c of contenu.confirmees) {
    const slug = slugTactique(c.tactique);
    colonne(slug).confirmees.push(c);
    tactiqueDe.set(c.techniqueId, slug);
    const parent = c.techniqueId.split('.')[0];
    if (!tactiqueDe.has(parent)) tactiqueDe.set(parent, slug);
  }
  for (const d of contenu.detections) {
    const slug = tactiqueDe.get(d.techniqueId) || tactiqueDe.get(d.techniqueId.split('.')[0]) || 'inconnue';
    colonne(slug).detections.push(d);
  }
  const ordre = [...TACTIQUES, 'autre', 'inconnue'].filter((s) => colonnes.has(s));
  return { colonnes, ordre };
}

export function MatriceAttack({ contenu, k, langue }) {
  const { colonnes, ordre } = regrouperAttack(contenu);
  if (ordre.length === 0) return <p className="fl-an-vide-msg">{k('attack_vide')}</p>;
  return (
    <>
      <div className="fl-an-attack">
        {ordre.map((slug) => {
          const col = colonnes.get(slug);
          return (
            <section key={slug} className="fl-an-col" aria-label={k(`tactique_${slug}`)}>
              <h4 className="fl-an-tactique">{k(`tactique_${slug}`)}</h4>
              <ul className="fl-an-techniques">
                {col.confirmees.map((c, i) => (
                  <li key={`c${i}`} className="fl-an-t fl-an-obs">
                    {`${c.techniqueId} ${c.nom}`.trim()}
                    <span className="fl-an-n">{c.evenements.toLocaleString(langue)}</span>
                  </li>
                ))}
                {col.detections.map((d, i) => (
                  <li key={`d${i}`} className="fl-an-t fl-an-det">
                    {`${d.techniqueId} ${k(ORIGINE_CLE[d.origine] || 'origine_etiquette')}`}
                    <span className="fl-an-n">{d.nombre.toLocaleString(langue)}</span>
                  </li>
                ))}
              </ul>
            </section>
          );
        })}
      </div>
      <p className="fl-an-legende">{k('attack_legende')}</p>
      {contenu.tronque === true && <p className="fl-an-legende fl-an-alerte">{k('attack_tronque')}</p>}
    </>
  );
}

export function Chronologie({ contenu, k }) {
  if (contenu.lignes.length === 0) return <p className="fl-an-vide-msg">{k('chronologie_vide')}</p>;
  return (
    <table className="fl-an-table">
      <thead>
        <tr>
          <th scope="col">{k('col_horodatage')}</th>
          <th scope="col">{k('col_hote')}</th>
          <th scope="col">{k('col_evenement')}</th>
          <th scope="col">{k('col_artefact')}</th>
        </tr>
      </thead>
      <tbody>
        {contenu.lignes.map((l, i) => (
          <tr key={i}>
            <td className="fl-an-mono">{l.horodatage ? formatHorodatage(l.horodatage) : k('sans_horodatage')}</td>
            <td>
              {l.hote}
              {l.utilisateur && <span className="fl-an-sous">{l.utilisateur}</span>}
            </td>
            <td>{l.description}</td>
            <td>{l.source}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const LARGEUR = 480;
const X_BARRE = 96;
const L_BARRE = 330;
const H_LIGNE = 22;

function largeurBarre(n, max) {
  if (!(n > 0) || !(max > 0)) return 0;
  return Math.max(1, Math.round((n / max) * L_BARRE * 10) / 10);
}

function Histogramme({ titre, resume, groupes, colonnes, langue }) {
  const lignes = [];
  groupes.forEach((g) => {
    const max = Math.max(0, ...g.lignes.map((l) => l.nombre));
    if (g.titre) lignes.push({ entete: g.titre });
    g.lignes.forEach((l) => lignes.push({ ...l, max }));
  });
  const hauteur = lignes.length * H_LIGNE + 4;
  const rangees = groupes[0].lignes.map((l, i) => ({ cle: l.cle, libelle: l.libelle, valeurs: groupes.map((g) => g.lignes[i].nombre) }));
  return (
    <figure className="fl-an-figure">
      <figcaption className="fl-an-figcap">{titre}</figcaption>
      <svg className="fl-an-svg" viewBox={`0 0 ${LARGEUR} ${hauteur}`} role="img" aria-label={resume} focusable="false">
        {lignes.map((l, i) => (
          l.entete
            ? <text key={`e${i}`} className="fl-an-svg-t" x="0" y={i * H_LIGNE + 15} aria-hidden="true">{l.entete}</text>
            : (
              <g key={`l${i}`} aria-hidden="true">
                <text className="fl-an-svg-k" x="0" y={i * H_LIGNE + 15}>{l.libelle}</text>
                {l.nombre > 0 && <rect className="fl-an-barre" x={X_BARRE} y={i * H_LIGNE + 4} height="12" width={largeurBarre(l.nombre, l.max)} />}
                <text className="fl-an-svg-n" x={LARGEUR} y={i * H_LIGNE + 15} textAnchor="end">{l.nombre.toLocaleString(langue)}</text>
              </g>
            )
        ))}
      </svg>
      <table className="sr-only">
        <caption>{titre}</caption>
        <thead>
          <tr>
            <th scope="col">{colonnes[0]}</th>
            {colonnes.slice(1).map((c) => <th key={c} scope="col">{c}</th>)}
          </tr>
        </thead>
        <tbody>
          {rangees.map((r) => (
            <tr key={r.cle}>
              <th scope="row">{r.libelle}</th>
              {r.valeurs.map((v, i) => <td key={i}>{v}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}

const NIVEAUX = [['critical', 'critique'], ['high', 'eleve'], ['medium', 'moyen'], ['low', 'faible'], ['informational', 'info'], ['inconnu', 'inconnu']];

const nombreDe = (serie, niveau) => {
  const ligne = serie.find((s) => s && s.niveau === niveau);
  return ligne ? Number(ligne.nombre) || 0 : 0;
};

export function Graphiques({ contenu, k, langue }) {
  const { sigma, hayabusa } = contenu.niveaux;
  const niveaux = NIVEAUX.filter(([n]) => n !== 'inconnu' || nombreDe(sigma, n) > 0 || nombreDe(hayabusa, n) > 0);
  const serie = (donnees) => niveaux.map(([n, cle]) => ({ cle: n, libelle: k(`niveau_${cle}`), nombre: nombreDe(donnees, n) }));
  const ligSigma = serie(sigma);
  const ligHaya = serie(hayabusa);
  const ioc = [...contenu.ioc.histogramme]
    .sort((a, b) => b.gravite - a.gravite)
    .map((h) => ({ cle: String(h.gravite), libelle: String(h.gravite), nombre: Number(h.nombre) || 0 }));
  const texte = (lignes) => lignes.map((l) => `${l.libelle} ${l.nombre}`).join(', ');
  return (
    <>
      <Histogramme
        titre={k('graphique_detections')}
        resume={`${k('graphique_detections')}. ${k('graphique_sigma')} : ${texte(ligSigma)}. ${k('graphique_hayabusa')} : ${texte(ligHaya)}`}
        groupes={[{ titre: k('graphique_sigma'), lignes: ligSigma }, { titre: k('graphique_hayabusa'), lignes: ligHaya }]}
        colonnes={[k('col_niveau'), k('col_regles'), k('col_evenements')]}
        langue={langue}
      />
      <Histogramme
        titre={k('graphique_ioc')}
        resume={`${k('graphique_ioc')} : ${ioc.map((l) => `${l.libelle} : ${l.nombre}`).join(', ')}`}
        groupes={[{ titre: null, lignes: ioc }]}
        colonnes={[k('col_gravite_ioc'), k('col_ioc')]}
        langue={langue}
      />
      <p className="fl-an-legende">{k('graphique_legende')}</p>
    </>
  );
}

