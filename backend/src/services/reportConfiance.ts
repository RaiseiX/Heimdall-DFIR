import crypto from 'crypto';
import { normaliserConfiance, Confiance } from './reportNeutralisation';
import { estSuffixePublic } from './reportSuffixesPublics';

export interface ConfianceEffective {
  confiance: Confiance;
  sha256: string;
}

const MAX = 200;

export interface ErreurConfianceStricte {
  chemin: string;
  message: string;
}

export function normaliserConfianceStricte(brut: unknown): Confiance | { erreurs: ErreurConfianceStricte[] } {
  const r = normaliserConfiance(brut);
  const erreurs: ErreurConfianceStricte[] = 'erreurs' in r ? [...r.erreurs] : [];
  const source = (brut && typeof brut === 'object' ? brut : {}) as Record<string, unknown>;
  const domaines = source.domaines;
  if (Array.isArray(domaines) && domaines.length <= MAX) {
    domaines.forEach((e, i) => {
      if (typeof e !== 'string') return;
      const n = normaliserConfiance({ domaines: [e] });
      if ('erreurs' in n) return;
      if (n.domaines.some((d) => estSuffixePublic(d))) erreurs.push({ chemin: `domaines[${i}]`, message: 'suffixe public' });
    });
  }
  if (erreurs.length) return { erreurs };
  return r as Confiance;
}

function entrees(brut: unknown, cle: 'domaines' | 'plages'): Confiance {
  const vide: Confiance = { domaines: [], plages: [] };
  if (!brut || typeof brut !== 'object') return vide;
  const liste = (brut as Record<string, unknown>)[cle];
  if (!Array.isArray(liste)) return vide;
  const out: Confiance = { domaines: [], plages: [] };
  for (const e of liste.slice(0, MAX)) {
    const n = normaliserConfianceStricte({ [cle]: [e] });
    if (!('erreurs' in n)) out[cle].push(...n[cle]);
  }
  return out;
}

export function lire(brut: unknown): Confiance {
  const d = entrees(brut, 'domaines');
  const p = entrees(brut, 'plages');
  return { domaines: d.domaines, plages: p.plages };
}

export async function confianceEffective(
  pool: { query: (sql: string, params?: unknown[]) => Promise<{ rows: Array<{ value?: unknown }> }> },
  contenuModele?: Record<string, any> | null,
): Promise<ConfianceEffective> {
  let plateforme: unknown = null;
  try {
    const r = await pool.query(`SELECT value FROM system_settings WHERE key = 'report_neutralisation'`);
    const v = r.rows[0]?.value as Record<string, unknown> | undefined;
    plateforme = v && typeof v === 'object' ? v.confiance : null;
  } catch {
    plateforme = null;
  }
  const modele = contenuModele && typeof contenuModele === 'object' ? contenuModele.neutralisation?.confiance : null;
  const a = lire(plateforme);
  const b = lire(modele);
  const confiance: Confiance = {
    domaines: [...new Set([...a.domaines, ...b.domaines])].sort(),
    plages: [...new Set([...a.plages, ...b.plages])].sort(),
  };
  const sha256 = crypto
    .createHash('sha256')
    .update(JSON.stringify({ domaines: [...confiance.domaines].sort(), plages: [...confiance.plages].sort() }))
    .digest('hex');
  return { confiance, sha256 };
}

type ListeConfiance = { domaines?: unknown; plages?: unknown } | null | undefined;

function liste(l: ListeConfiance, cle: 'domaines' | 'plages'): string[] {
  const v = l && typeof l === 'object' ? l[cle] : null;
  return Array.isArray(v) ? v.filter((e): e is string => typeof e === 'string') : [];
}

export function diffConfiance(avant: ListeConfiance, apres: ListeConfiance): {
  ajoutes: Confiance;
  retires: Confiance;
} {
  const d = (a: string[], b: string[]) => b.filter((e) => !a.includes(e)).sort();
  const ajoutes: Confiance = { domaines: [], plages: [] };
  const retires: Confiance = { domaines: [], plages: [] };
  for (const cle of ['domaines', 'plages'] as const) {
    ajoutes[cle] = d(liste(avant, cle), liste(apres, cle));
    retires[cle] = d(liste(apres, cle), liste(avant, cle));
  }
  return { ajoutes, retires };
}
