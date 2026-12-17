import api from '../../../utils/api';

const RE_ID = /^\d{1,9}$/;
const RE_SHA = /^[0-9a-f]{64}$/;

function id(v) {
  const s = String(v);
  if (!RE_ID.test(s)) throw new Error('identifiant de modele invalide');
  return s;
}

const RE_EXEMPLE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const TYPE_ZIP = 'application/zip';
const TYPE_DOCX = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';

const base = (v) => `/reports/templates/${id(v)}`;

export const modelesAPI = {
  polices: () => api.get('/reports/templates/polices'),
  lire: (m) => api.get(base(m)),
  revision: (m, numero) => api.get(`${base(m)}/revisions/${id(numero)}`),
  reviser: (m, contenu, baseNumero) => api.post(`${base(m)}/revisions`, { contenu, base_numero: baseNumero }),
  apercu: (m, contenu) => api.post(`${base(m)}/apercu`, { contenu }, { responseType: 'blob' }),
  enregistrerCollab: (m, baseNumero) => api.post(`${base(m)}/collaboration/enregistrer`, { base_numero: baseNumero }),
  dupliquer: (m, nom) => api.post(`${base(m)}/dupliquer`, nom ? { name: nom } : {}),
  deposerLogo: (m, fichier) => api.post(`${base(m)}/logos`, fichier, { headers: { 'Content-Type': fichier.type } }),
  importerDocx: (fichier, nom) => {
    const n = typeof nom === 'string' ? nom.trim() : '';
    return api.post('/reports/templates/import-docx', fichier, {
      params: n ? { nom: n } : undefined,
      headers: { 'Content-Type': TYPE_DOCX },
    });
  },
  exporter: (m, numero) => api.get(`${base(m)}/export`, numero === undefined
    ? { responseType: 'blob' }
    : { responseType: 'blob', params: { numero: id(numero) } }),
  importerArchive: (fichier, nom) => {
    const n = typeof nom === 'string' ? nom.trim() : '';
    return api.post('/reports/templates/import-archive', fichier, {
      params: n ? { nom: n } : undefined,
      headers: { 'Content-Type': TYPE_ZIP },
    });
  },
  exemples: () => api.get('/reports/templates/exemples'),
  copierExemple: (exemple, nom) => {
    if (!RE_EXEMPLE.test(String(exemple))) throw new Error('identifiant d exemple invalide');
    return api.post(`/reports/templates/exemples/${exemple}/copier`, { nom });
  },
  logo: (m, sha) => {
    if (!RE_SHA.test(sha)) throw new Error('empreinte de logo invalide');
    return api.get(`${base(m)}/logos/${sha}`, { responseType: 'blob' });
  },
};
