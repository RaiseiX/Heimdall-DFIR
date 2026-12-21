export const DATE_VAGUE = {
  fr: [
    'récemment', 'dernièrement', 'avant-hier', "hier(?: (?:matin|soir|après-midi))?", "aujourd'hui", 'demain',
    'ce (?:matin|soir)', "cet après-midi", 'cette (?:semaine|nuit)', 'ce mois-ci',
    'la semaine (?:dernière|passée|prochaine)', 'le mois (?:dernier|passé|prochain)',
    "l'année (?:dernière|passée|prochaine)", 'il y a (?:quelque temps|peu|longtemps)',
    'il y a (?:quelques|plusieurs|bien des) (?:jours|semaines|mois|années|heures|minutes)',
    'ces (?:derniers|dernières) (?:jours|semaines|mois|temps|heures)', 'ces temps-ci', "tout à l'heure",
    'plus tôt dans la (?:journée|semaine)', 'à une date (?:antérieure|ultérieure|indéterminée)',
    'à un moment donné', 'dans un futur proche', 'prochainement', 'bientôt',
  ],
  en: [
    'recently', 'lately', 'yesterday', 'today', 'tomorrow', 'earlier today',
    'earlier this (?:week|month|year)', 'last (?:week|month|year|night)',
    'this (?:morning|afternoon|evening|week|month)',
    '(?:a few|several|some) (?:days|weeks|months|years|hours|minutes) ago',
    'some time ago', 'a while ago', 'not long ago', 'in recent (?:days|weeks|months)',
    'the other day', 'at one point', 'at some point', 'in the near future',
  ],
};

export const DATE_ABSOLUE = /\d{4}-\d{2}-\d{2}|\d{1,2}[/.]\d{1,2}[/.]\d{2,4}|\d{1,2}(?:er)?\s+\p{L}+\s+\d{4}|\p{L}+\s+\d{1,2},?\s+\d{4}/u;

export const QUANTITE_VAGUE = {
  fr: [
    'plusieurs', 'quelques(?:-uns|-unes)?', "beaucoup (?:de|d')", 'de nombreu(?:x|ses)', 'nombreu(?:x|ses)',
    'un grand nombre', 'un certain nombre', 'un petit nombre', 'bon nombre', 'la plupart',
    "peu (?:de|d')", 'énormément', 'de multiples', 'divers(?:es)?', 'une majorité', 'une minorité',
    'une poignée', "(?:dizaines|centaines|milliers) (?:de|d')", "plein (?:de|d')", "trop (?:de|d')",
    'un nombre (?:important|élevé|significatif|limité|conséquent|considérable)',
    'une quantité (?:importante|élevée|significative|limitée|considérable)',
  ],
  en: [
    'several', 'a few', 'many', 'numerous', 'multiple', 'a number of', 'a lot of', 'lots of',
    'a (?:large|small|significant|limited) number of', 'a handful of', '(?:dozens|hundreds|thousands) of',
    'the majority of', 'most of the', 'various', 'a majority', 'a minority', 'plenty of',
    'too (?:many|few)', 'very few', 'few', 'countless',
  ],
};

export const FORMULATION_AMBIGUE = {
  fr: [
    'compatibles? avec', "semble(?:nt)? (?:indiquer|suggérer|montrer)", 'semblerait', 'sembleraient',
    'pourrai(?:t|ent) (?:indiquer|suggérer|laisser penser)', 'laisse(?:nt)? (?:penser|supposer|croire|présager)',
    'tend(?:ent)? à (?:indiquer|suggérer|montrer)', 'tendrait à (?:indiquer|suggérer|montrer)', 'paraî(?:t|ssent) (?:indiquer|suggérer)',
    'cohérent(?:e)?s? avec', 'fait(?:s)? penser à',
  ],
  en: [
    'consistent with', 'suggests', 'seem(?:s)? to (?:indicate|suggest|show|point to)',
    'appear(?:s)? to (?:indicate|suggest|show|point to)', '(?:may|might|could) (?:indicate|suggest|point to)',
    'is indicative of', 'are indicative of', 'compatible with',
  ],
};

export const SIGLES_CONNUS = new Set([
  'IP', 'URL', 'URI', 'PDF', 'DNS', 'USB', 'UTC', 'GMT', 'ID', 'OK', 'PC', 'OS', 'AM', 'PM',
  'HTTP', 'HTTPS', 'TCP', 'UDP', 'SMB', 'RDP', 'SSH', 'FTP', 'TLS', 'SSL', 'VPN', 'API', 'LAN', 'WAN', 'MAC',
  'KB', 'MB', 'GB', 'TB', 'SQL', 'XML', 'JSON', 'CSV', 'HTML', 'CPU', 'RAM', 'GPS', 'SMS', 'ISO',
  'MD5', 'SHA', 'SHA1',
  'TXT', 'ZIP', 'EXE', 'DLL', 'LNK', 'LOG', 'EVTX',
  'GET', 'POST', 'SYSTEM', 'NULL', 'TRUE', 'FALSE', 'NOTE', 'INFO', 'WARN', 'ERROR', 'DEBUG',
]);

export const MOTS_NON_PARTICIPES_FR = new Set([
  'ici', 'ainsi', 'aussi', 'puis', 'jadis', 'mais', 'depuis', 'parmi', 'midi', 'lundi', 'mardi', 'mercredi', 'jeudi',
  'vendredi', 'samedi', 'oui', 'peu', 'feu', 'lieu', 'bleu', 'jeu', 'cependant', 'pourtant', 'aujourd', 'ennui',
]);

export const PARTICIPES_IRREGULIERS_FR = [
  'fait', 'dit', 'écrit', 'décrit', 'inscrit', 'transcrit', 'prescrit', 'ouvert', 'couvert', 'offert', 'découvert',
  'souffert', 'détruit', 'construit', 'produit', 'réduit', 'introduit', 'conduit', 'séduit', 'joint', 'rejoint',
  'atteint', 'éteint', 'contraint', 'craint', 'restreint', 'peint', 'mis', 'pris', 'compris', 'appris', 'surpris',
  'repris', 'entrepris', 'commis', 'soumis', 'admis', 'permis', 'promis', 'transmis', 'remis', 'exclu', 'inclus',
  'exclus', 'conclu', 'dû', 'né', 'cuit', 'résolu',
];

export const PARTICIPES_IRREGULIERS_EN = new Set([
  'made', 'done', 'taken', 'given', 'seen', 'found', 'shown', 'known', 'written', 'sent', 'built', 'held', 'kept',
  'left', 'lost', 'brought', 'bought', 'caught', 'chosen', 'driven', 'forgotten', 'hidden', 'broken', 'stolen',
  'spoken', 'begun', 'drawn', 'grown', 'thrown', 'worn', 'torn', 'overwritten', 'paid', 'said', 'laid', 'led',
  'told', 'sold', 'understood', 'withdrawn', 'reset', 'rewritten', 'undone', 'bound',
]);

export const MOTS_NON_PARTICIPES_EN = new Set([
  'indeed', 'hundred', 'speed', 'need', 'seed', 'feed', 'embed', 'proceed', 'exceed', 'succeed', 'bleed', 'breed',
  'creed', 'greed', 'weed', 'steed', 'sacred', 'naked', 'wicked', 'rugged', 'crooked', 'ragged', 'beloved',
]);

export const CERTITUDE = {
  fr: [
    'prouve', 'démontre', 'établit', 'confirme', 'il est certain', 'certainement', 'sans aucun doute',
    'de toute évidence', 'assurément', 'indéniablement',
  ],
  en: [
    'proves', 'demonstrates', 'establishes', 'confirms', 'it is certain', 'certainly', 'undoubtedly',
    'without doubt', 'clearly shows',
  ],
};

export const ATTENUATION = {
  fr: [
    'pourrait', 'pourraient', 'peut-être', 'probablement', 'vraisemblablement', 'il est possible', 'semble', 'semblent',
  ],
  en: ['may', 'might', 'could', 'likely', 'possibly', 'appears', 'suggests', 'not', 'does not'],
};

export const NEGATION_AVANT_FR = /(?<![\p{L}\p{N}_])n(?:e\s|['’])/iu;
export const NEGATION_APRES_FR = /(?<![\p{L}\p{N}_])(?:pas|jamais)(?![\p{L}\p{N}_])/iu;

export const MARQUEURS_HYPOTHESE = {
  fr: ['hypothèses?', 'nous supposons', 'on suppose', 'supposons'],
  en: ['hypothes[ie]s', 'we assume', 'assuming'],
};

export const HYPOTHESE_TRANCHEE = {
  fr: ['écartée?s?', 'rejetée?s?', 'réfutée?s?', 'invalidée?s?', 'infirmée?s?', 'exclue?s?'],
  en: ['ruled out', 'rejected', 'refuted', 'disproved', 'discarded', 'dismissed'],
};

export const GRAVITE = {
  fr: {
    mots: ['gravité', 'sévérité', 'criticité', 'niveau de risque'],
    niveaux: {
      critique: 4, élevée: 3, élevé: 3, haute: 3, haut: 3, moyenne: 2, moyen: 2, modérée: 2, modéré: 2, faible: 1, basse: 1, bas: 1,
    },
  },
  en: {
    mots: ['severity', 'criticality', 'risk level'],
    niveaux: { critical: 4, high: 3, medium: 2, moderate: 2, low: 1 },
  },
};

export const GRAVITE_MOTS_MAX = 4;

export const NOMS_COMPTES = {
  fr: {
    postes: 'poste', poste: 'poste', machines: 'machine', machine: 'machine', hôtes: 'hôte', hôte: 'hôte',
    serveurs: 'serveur', serveur: 'serveur', comptes: 'compte', compte: 'compte', utilisateurs: 'utilisateur',
    utilisateur: 'utilisateur', fichiers: 'fichier', fichier: 'fichier', iocs: 'ioc', ioc: 'ioc',
    'adresses ip': 'adresse ip', 'adresse ip': 'adresse ip', connexions: 'connexion', connexion: 'connexion',
  },
  en: {
    hosts: 'host', host: 'host', machines: 'machine', machine: 'machine', workstations: 'workstation', workstation: 'workstation',
    servers: 'server', server: 'server', accounts: 'account', account: 'account', users: 'user', user: 'user',
    files: 'file', file: 'file', iocs: 'ioc', ioc: 'ioc', 'ip addresses': 'ip address', 'ip address': 'ip address',
    connections: 'connection', connection: 'connection',
  },
};

export const MOTS_LIAISON = {
  fr: new Set([
    'de', 'd', 'du', 'des', 'la', 'le', 'les', 'l', 'et', 'ou', 'sur', 'dans', 'à', 'au', 'aux', 'par', 'pour', 'avec',
    'ont', 'sont', 'est', 'a', 'été', 'avait', 'avaient', 'sera', 'seront', 'en', 'vers', 'chez', 'entre', 'sous', 'qui', 'que', 'qu',
  ]),
  en: new Set([
    'of', 'and', 'or', 'on', 'in', 'to', 'for', 'by', 'with', 'have', 'has', 'had', 'from', 'that', 'which', 'were', 'was',
    'are', 'is', 'will', 'been', 'be', 'at', 'as', 'the', 'a', 'an',
  ]),
};

export const EVENEMENTS = {
  fr: ['compromission initiale', 'accès initial', 'première connexion', 'exfiltration', 'détection', 'chiffrement'],
  en: ['initial compromise', 'initial access', 'first connection', 'exfiltration', 'detection', 'encryption'],
};

export const MOIS = {
  fr: {
    janvier: 1, fevrier: 2, mars: 3, avril: 4, mai: 5, juin: 6, juillet: 7, aout: 8, septembre: 9, octobre: 10, novembre: 11, decembre: 12,
  },
  en: {
    january: 1, february: 2, march: 3, april: 4, may: 5, june: 6, july: 7, august: 8, september: 9, october: 10, november: 11, december: 12,
  },
};

export const FUSEAUX_ABREVIATIONS = { UTC: 0, GMT: 0, CET: 60, CEST: 120 };

export const MARQUEURS_DUREE = /(?:pendant|durant|dur[ée]e?s?|dura|duré|for|lasted|lasting|duration|over|within|after|après|environ|about|approximately)\s+(?:(?:environ|about|près de|nearly|almost)\s+)?$/iu;

export const EXTENSIONS_FICHIER = ['exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'hta', 'lnk', 'sys', 'msi', 'scr', 'jar'];

export const NOMS_NON_FICHIERS = new Set(['node', 'vue', 'react', 'next', 'd3', 'three', 'chart', 'express', 'angular', 'ember', 'backbone', 'alpine']);

export const PREFIXES_NON_HOTE = new Set([
  'CVE', 'CWE', 'CAPEC', 'INC', 'SHA', 'MD', 'UTF', 'AES', 'RSA', 'TLS', 'SSL', 'ISO', 'RFC', 'ID', 'KB', 'TCP', 'UDP', 'HTTP', 'HTTPS',
  'IPV', 'WIN', 'T', 'TA', 'S', 'EVT', 'RAI', 'NIST', 'ISO', 'ASCII', 'BASE', 'SQL', 'DNS', 'UDP', 'X', 'IEEE', 'AV', 'AC', 'PR', 'UI',
]);

export const DOMAINES_NON_COMPTE = new Set(['AUTHORITY', 'BUILTIN', 'NT', 'WORKGROUP', 'WINDOWS', 'PROGRAM', 'USERS', 'SYSTEM32', 'SYSVOL', 'SYSTEM', 'LOCAL']);
