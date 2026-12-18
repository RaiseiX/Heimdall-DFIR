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
