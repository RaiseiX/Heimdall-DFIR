# Changelog — Heimdall DFIR

All notable changes to this project are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) — Semantic Versioning.

---

## [Unreleased]

### Added

- **Activation des sauvegardes** — `start.sh` propose d'activer les sauvegardes à la fin de l'installation (non par défaut). `bash backup.sh setup` fait la même chose à tout moment : destination, mot de passe, heure et rétention, puis initialisation du dépôt et planification quotidienne. Nouvelles commandes `schedule HH:MM`, `unschedule` et `status`
- **État des sauvegardes visible** — les sauvegardes ne sont pas activées par défaut, et la plateforme le dit : bandeau pour les administrateurs sur le tableau de bord et dans l'Administration, champ `backups` dans `/api/health` (`disabled`, `stale` ou `ok`), rappel à la fin de `start.sh`, `start.ps1` et `update.sh`. L'état se fonde sur la dernière sauvegarde réussie, pas sur un réglage ; le délai de retard se règle par `BACKUP_MAX_AGE_HOURS` (48 h par défaut)
- **Tutoriel « Sauvegardes »** dans les deux README
- **Interface commune pour les fournisseurs d'IA (préparation)** — un dossier `aiProviders` définit l'interface d'un fournisseur d'IA, le connecteur Ollama (qui délègue au routeur actuel) et un registre. Il n'est pas encore branché : l'application continue d'appeler Ollama exactement comme avant. Il prépare l'ajout de serveurs compatibles OpenAI, de Claude et de Gemini, configurés par un administrateur.
- **Configuration des fournisseurs d'IA par l'administrateur** — l'onglet IA de l'administration permet de déclarer des fournisseurs (Ollama, serveur compatible OpenAI, Claude, Gemini), de saisir une clé API et de les activer. Les clés sont chiffrées en base (AES-256-GCM, clé `AI_SECRETS_KEY`) et ne sont jamais renvoyées à l'écran ni journalisées. Un fournisseur est désactivé par défaut ; un fournisseur externe doit être en https ; toute affaire est confidentielle par défaut, y compris les affaires existantes, et une affaire confidentielle ne peut jamais utiliser un fournisseur externe ; pour autoriser l'externe il faut retirer la confidentialité puis l'autoriser explicitement, et une demande contradictoire est refusée (réglage réservé aux administrateurs et chefs d'équipe). Chaque création, modification et suppression est journalisée dans la même transaction que le changement : si l'audit échoue, rien n'est modifié. Aucun fournisseur externe n'est encore branché : seule la configuration existe.
- **Connecteur d'IA compatible OpenAI et garde d'accès externe (préparation)** — un connecteur parle le format OpenAI (LM Studio, vLLM, llama.cpp, box IA locales, ou un fournisseur externe) avec flux, appel d'outils et liste de modèles. Les redirections sont refusées, la taille des réponses est plafonnée et la clé API est masquée dans les erreurs. Pour un fournisseur externe, un wrapper vérifie avant chaque appel que le fournisseur est activé et que l'affaire l'autorise (jamais pour une affaire confidentielle), écrit une entrée d'audit avant l'envoi (si elle échoue, rien n'est envoyé) puis une entrée avec le nombre de jetons, jamais le contenu. Un point d'entrée unique calcule la classe du fournisseur côté serveur, et un test interdit de contourner la garde. Le connecteur n'est pas encore branché au chat : aucun changement visible.
- **Connecteurs d'IA Claude (Anthropic) et Gemini (préparation)** — deux connecteurs parlent les API d'Anthropic et de Google, avec flux, appel d'outils (réponses non diffusées) et liste de modèles. Ils sont toujours classés externes : adresse en https obligatoire, passage par la garde d'accès (jamais pour une affaire confidentielle) et audit avant l'envoi. La clé Gemini part dans un en-tête, jamais dans l'URL. Aucun paramètre de température n'est envoyé à ces deux fournisseurs. Deux réglages optionnels : `AI_ANTHROPIC_VERSION` (défaut `2023-06-01`) et `AI_EXTERNAL_MAX_TOKENS` (défaut 4096). Testés contre de faux serveurs seulement, et non branchés au chat : aucun changement visible.
- **Boîte de réception et notifications avec historique** — une cloche avec compteur dans la barre latérale et une page `/inbox` (Non lues, Toutes, Archivées) regroupent les notifications de chaque personne, avec lecture, archivage, « tout marquer comme lu » et mise à jour en direct. Une notification liée à une affaire n'est créée que pour les personnes qui y ont accès, et une personne ne lit que les siennes. Le texte est toujours affiché comme texte. Les notifications lues et archivées depuis plus de 90 jours peuvent être purgées (`INBOX_RETENTION_DAYS`, purge non planifiée pour l'instant). Les anciens « pings » du chat restent affichés. Le service est prêt, mais aucun événement (affectation, preuve infectée, rapport prêt) n'en envoie encore : ils viendront avec les tickets suivants.
- **Fournisseur d'IA choisi par affaire** — le chat, le mode agent et les brouillons de rapport utilisent désormais le fournisseur configuré pour l'affaire, au lieu d'appeler Ollama directement. Sans fournisseur choisi, rien ne change : l'affaire reste sur l'Ollama local. Un chef d'équipe ou un administrateur règle la confidentialité, l'IA externe et le fournisseur depuis le menu ··· de l'affaire (« IA de l'affaire ») ; choisir un fournisseur externe ou autoriser l'IA externe demande une confirmation qui nomme le fournisseur. Un fournisseur externe n'est accepté que sur une affaire non confidentielle qui l'autorise ; passer l'affaire en confidentielle ou retirer l'autorisation détache le fournisseur externe dans la même transaction, avec l'avant et l'après dans l'audit. Avec un fournisseur externe, le modèle est celui configuré par l'administrateur, jamais celui demandé par le navigateur. Migration `20261209120000_case_ai_provider.sql` (colonne `cases.ai_provider_id`).
- **Avertissement sur les textes écrits par l'IA** — un narratif de rapport produit par l'IA est suivi d'une mention discrète : le texte a été généré par une IA, peut contenir des erreurs ou des hallucinations et doit être vérifié par l'analyste. Les brouillons IA l'affichent aussi à l'écran. Un narratif écrit par l'analyste n'en a pas. Quand l'IA est refusée ou échoue pendant la génération, le rapport est produit sans narratif et l'analyste en est averti.

- **Éditeur de rapport façon traitement de texte, à plusieurs** — l'onglet Rédaction remplace les sept zones de texte brut par un vrai éditeur partagé en direct : titres, gras, italique, souligné, barré, code, listes, listes de tâches, citations, blocs de code, tableaux et liens. Une barre compacte, une bulle sur le texte sélectionné, le menu « / » et les raccourcis Markdown (`##`, `-`, `1.`, `>`, ```` ``` ````, `[ ]`) évitent de chercher les outils ; un tableau a sa propre barre quand le curseur y est. Chaque analyste voit le curseur nommé de ses collègues et la section où ils écrivent. Le plan du rapport donne l'état de chaque section (vide, nombre de mots, passages IA à vérifier) et mène à la prochaine section vide ou au prochain passage IA. Une entrée du carnet s'insère par « Insérer dans… » ou par glisser-déposer, avec sa source. L'aperçu PDF s'affiche à côté de l'éditeur sans créer de rapport (il est inscrit au journal d'audit), et le PDF reprend la mise en forme. Les brouillons existants sont convertis une seule fois à leur première ouverture, sans perte.
- **Passages IA à valider** — le texte proposé par l'IA reste souligné en pointillé tant qu'un analyste ne l'a pas validé ou retiré (« Annuler » pendant 7 s). Dans le PDF, un passage non validé sort en italique, suivi de la note « Passage proposé par une IA, non validé par l'analyste. », et l'avertissement complet avec le nom du modèle est imprimé tant qu'il en reste un.
- **Historique du rapport, versions et provenance** — chaque modification du rapport est inscrite dans un journal en ajout seul, dans la même transaction que l'enregistrement : ni le journal ni les versions ne peuvent être modifiés ou effacés, sauf par la purge d'une affaire. Le mode Historique de l'onglet Rédaction regroupe le journal (qui a écrit quoi, quand, et les passages IA validés), les versions (manuelles, avant restauration, exportées), la comparaison de deux versions, l'attribution par auteur, ainsi que le rejeu et la vérification d'une version : empreinte, rejeu du journal et ancrage dans l'audit. Une restauration crée une nouvelle version sans rien effacer. Chaque export PDF fige une version, et son empreinte SHA-256 est revérifiée au téléchargement : un PDF altéré est refusé et l'écart est audité. Si le contenu n'a pas changé depuis le dernier export, la version existante est réutilisée. Migrations `20261211120000_report_history.sql`, `20261212090000_report_history_fixes.sql` et `20261213090000_report_history_limits.sql`.
- **Quota d'historique par affaire** — l'historique d'une affaire est plafonné à 200 Mo (`REPORT_HISTORY_QUOTA_BYTES`, en octets, au moins 1 Mo). Le compteur inclut un surcoût fixe par ligne. L'édition est refusée dès 95 % du plafond avec un message clair, et chaque refus est audité ; rien n'est effacé. L'export PDF officiel reste possible au-delà, et le dépassement est noté dans l'audit. Si des modifications n'ont pas pu être enregistrées, le PDF part du dernier état enregistré et l'analyste en est averti. Une restauration ou un remplissage IA refusé par le quota est annulé entièrement. Les exports et restaurations sont limités à 20 par heure et par personne, avec le délai d'attente affiché.
- **Modèles de rapport à révisions immuables** — chaque modification d'un modèle crée une révision numérotée qui n'est jamais modifiée ni effacée, avec son empreinte, et chaque création, révision, archivage et changement de modèle par défaut ou d'affaire est inscrit à l'audit. Le modèle « Heimdall » intégré reprend le rendu historique à l'identique. Le modèle d'un export est résolu côté serveur (rapport, affaire, défaut de la plateforme, modèle intégré) : un modèle archivé n'est utilisable que par un chef d'équipe ou un administrateur, et la version exportée enregistre la révision utilisée (`report_versions.template_revision_id`), tout comme l'audit de chaque export (`report_export`, `generate_report`, `report_version_created`) dans `template_revision_id`. Une version d'export n'est réutilisée que si le contenu et la révision du modèle sont identiques : changer de modèle crée une nouvelle version. Les écritures de modèles sont limitées à 30 par heure et par personne. Les routes passent de `/api/reports/templates` à un routeur dédié.

### Changed

- **Accent améthyste** — la couleur d'accent passe du violet bleuté très saturé (`#8b7fff`) à un violet améthyste plus retenu : `#a08fd6` sur le thème sombre, `#6f5ab3` sur le thème clair. L'ancien accent du thème clair n'atteignait que 4,3 de contraste sur le fond ; le nouveau atteint au moins 4,5 sur toutes les surfaces, dans les deux thèmes. Le texte posé sur un bouton plein utilise une nouvelle couleur dédiée, `--fl-on-accent` : sombre sur l'améthyste, blanc sur le violet du thème clair. Avant, il était blanc partout, donc peu lisible sur le thème sombre. Les couleurs de la carte réseau ne changent pas.
- **Copie locale de la base** — l'onglet « Sauvegardes » de l'Administration devient « Copie locale » : il copie la base seule, sur la même machine, et dit clairement que ce n'est pas une sauvegarde
- **Chat IA sur un hôte sans GPU** — les délais « aucun jeton reçu » (`AI_STREAM_IDLE_MS`) et de génération (`AI_GEN_TIMEOUT_MS`) passent de 2 et 3 minutes à 10 minutes : un processeur seul peut mettre plusieurs minutes à produire le premier jeton. Le modèle reste choisi automatiquement parmi ceux installés ; `.env.example` propose désormais `qwen2.5:3b`, plus rapide sur processeur.
- **Console du navigateur** — l'ouverture d'une affaire n'écrit plus de messages de débogage dans la console. L'un d'eux affichait l'objet complet de l'affaire. Le message d'erreur en cas d'échec du chargement est conservé.
- **Fenêtre de contexte et maintien en mémoire du modèle IA réglables** — le backend envoie `AI_NUM_CTX` (8192 par défaut) et `AI_KEEP_ALIVE` (30 minutes) à Ollama pour le chat, les rapports et le mode agent. Sans cela, Ollama prenait 4096 jetons sur processeur seul et coupait le milieu d'un prompt plus long, sans erreur : une consigne placée au début pouvait être perdue. Le modèle reste chargé 30 minutes au lieu de 5, et le cache mémoire grossit d'environ 0,3 Go pour le 3B. Le nombre de jetons du prompt et de la réponse est journalisé (jamais le contenu), avec un avertissement quand le prompt atteint la fenêtre. Une valeur absente ou invalide laisse le comportement d'Ollama inchangé.
- **Prompt du chat IA réordonné pour réutiliser le cache d'Ollama** — les consignes, l'affaire et le contexte d'enquête viennent d'abord, puis les alertes, IOC, artefacts, pièces et notes, et en dernier les éléments pertinents à la question. Les compteurs ont quitté les titres de section et chaque tri a une clé unique, donc le début du prompt reste identique d'une question à l'autre. Mesuré sur le 3B, processeur seul, environ 1 450 jetons : la deuxième question passe de 101 s à 12 s.
- **Auto-triage toujours en local** — l'auto-triage lancé après un parsing n'envoie jamais de données à un fournisseur externe, même si l'affaire l'autorise : seules les actions d'un analyste peuvent le faire. Il est sauté pour une affaire liée à un fournisseur externe.
- **Erreurs de l'IA expliquées** — les trois fenêtres de chat affichent un message clair quand l'IA externe est refusée pour l'affaire, quand le fournisseur répond en erreur ou quand le service est indisponible, et le flux s'arrête à la première erreur.

- **Canal temps réel du rapport durci** — le serveur vérifie l'accès de l'analyste à l'affaire à chaque envoi et coupe l'édition dès qu'il le perd. Chaque modification est contrôlée avant d'être appliquée : seuls les éléments, styles et attributs de l'éditeur passent, avec une profondeur limitée. Le débit (30 modifications et 2 Mo par seconde), la taille d'un rapport (10 Mo) et la longueur du PDF (200 pages de texte rédigé) sont plafonnés, et un seul aperçu à la fois est permis par personne. Un message mal formé ne fait plus planter le serveur, et un curseur forgé par un collègue ne bloque plus les autres éditeurs. Quand une modification est refusée pour excès de débit, le navigateur se resynchronise et la renvoie ; un refus de contenu ou de taille passe l'éditeur en lecture seule avec un message clair.
- **Politique de sécurité du contenu** — Traefik autorise `frame-src 'self' blob:` pour afficher l'aperçu PDF intégré ; seuls des fichiers créés par la page elle-même peuvent s'y afficher.
- **Modèles de rapport réservés aux chefs d'équipe et administrateurs** — créer, modifier, archiver ou supprimer un modèle demande le rôle chef d'équipe ou administrateur ; un analyste peut toujours en choisir un, mais ne voit plus ces commandes. Supprimer un modèle l'archive désormais (ses révisions et les exports passés restent lisibles). Un auteur qui n'a pas ce rôle ne peut plus modifier son propre modèle.

### Fixed

- **Contrôle des traductions** — `npm run i18n:check` lit désormais les mêmes fichiers que l'application, `inbox.fr.json` et `inbox.en.json` compris. Il signalait à tort 22 clés de la boîte de réception comme absentes, alors qu'elles s'affichaient bien.
- **Super Timeline : une recherche en échec n'est plus présentée comme vide** — quand le chargement échoue, la timeline affiche « La recherche n'a pas abouti » et propose « Réessayer », en gardant les filtres. Avant, elle affichait « aucun événement ». Un résultat vraiment vide liste désormais tous les filtres actifs, y compris ceux qui n'avaient pas de pastille : détections seulement, nature, nom d'artefact, chasse, résultat, preuve, fournisseur, SHA-1. Le compteur de filtres de la barre d'état suit la même liste.
- **Super Timeline : export CSV aligné sur l'écran** — l'export envoie les mêmes filtres que la grille : fournisseur, SHA-1, sévérité, nom d'artefact, nature, preuves, résultat, chasse, opérateurs des colonnes, tri multiple. Il indique aussi qu'il est en cours et signale son échec. Le serveur n'applique pas encore la nature ni le tri à l'export.
- **Super Timeline : premier clic sur un type d'artefact** — quand aucun type n'est sélectionné, le clic sélectionne ce seul type. Avant, il l'excluait.
- **Super Timeline : échecs signalés** — l'envoi au carnet, les notes, les étiquettes et les recherches enregistrées signalent maintenant leur échec. Une note qui n'a pas pu être enregistrée garde le texte saisi. Le renommage et la suppression d'une recherche se font dans la page, sans boîte de dialogue du navigateur.
- **Super Timeline : aide exacte** — l'aide n'annonce plus les raccourcis `E` et `← →`, qui n'existaient pas. Elle documente `d`, Ctrl+clic, Maj+clic et le glisser-déposer pour grouper. Les libellés de l'aide, des filtres, du regroupement, des notes et des recherches sont traduits en français et en anglais.
- **Sources fantômes dans le PDF du rapport** — un lien vers une affaire écrit dans un bloc de code, ou tapé en clair, était compté comme source : l'annexe listait une source citée nulle part et les numéros du texte étaient décalés. Seuls les vrais liens comptent maintenant.
- **Copie locale de la base** — le dossier `/app/backups` appartenait à root alors que le backend tourne sous `node` : la copie ne pouvait pas être écrite
- **Réglages de l'IA ignorés** — `docker-compose.yml` ne transmettait au backend que `OLLAMA_URL` : les variables `AI_MODEL`, `AI_MAX_HISTORY_MESSAGES`, `AI_TEMPERATURE` et les délais du `.env` n'avaient aucun effet. Elles sont maintenant transmises. Sur un hôte lent, le chat IA était coupé après 2 minutes sans réponse et l'interface restait en chargement.
- **Directive `/no_think` réservée à la famille Qwen 3** — le chat IA ajoutait la ligne `/no_think` en tête du prompt système de tous les modèles, alors que cette directive ne sert que pour Qwen 3. Pour `qwen2.5` ou `llama`, elle n'était qu'un texte parasite : une réponse du chat a même renvoyé cette ligne. Elle n'est maintenant ajoutée qu'aux modèles dont le nom commence par `qwen3`. Le comportement ne change pas pour Qwen 3.
- **Menu des questions suggérées du chat IA** — le bouton à icône de livre ne refermait pas le menu quand on cliquait dessus : le clic fermait le menu, puis le rouvrait aussitôt. Le même bouton le referme maintenant. Les autres comportements ne changent pas : un clic ailleurs dans la page referme le menu, un clic dans le panneau le laisse ouvert.
- **Historique du chat IA** — l'IA recevait les 10 plus anciens messages de l'affaire au lieu des 10 plus récents, et l'écran d'historique affichait les 30 plus anciens : après quelques échanges, la fin de la conversation était absente. Les plus récents sont maintenant retenus et rendus dans l'ordre chronologique.

### Security

- **Outils de développement à jour** — `vite` passe en 6, `vitest` en 3, et `handlebars`, `brace-expansion`, `browserslist`, `postcss` et `source-map-js` sont rafraîchis dans les fichiers de verrouillage. Ces paquets ne sont pas livrés dans l'application. Alertes Dependabot du frontend : 13 → 6, plus aucune haute. Backend : 17 → 13, plus aucune critique. Il reste deux alertes critiques sur `vitest` et `tinypool` : leur correctif demande `vitest` 5, une version majeure non décidée.
- **Journaux et analyse des requêtes à jour** — `morgan` passe en 1.12.1 : un guillemet ou un séparateur de ligne glissé dans un champ fourni par le client, comme le user-agent, ne peut plus fausser une ligne de journal. `qs` passe en 6.17.1, imposé par un `overrides` car Express exigeait la série 6.15. `npm audit` du backend : 13 → 11 alertes, `qs` et `morgan` n'y figurent plus.
- **Lecture protobuf et XML à jour** — `protobufjs` passe en 7.6.6 et `fast-xml-parser` en 5.12.1, utilisé par le client `minio` pour lire les réponses S3. Deux paquets transitifs s'ajoutent (`anynum`, `is-unsafe`). `npm audit` du backend : 11 → 9 alertes.
- **Routeur de l'interface à jour** — `react-router-dom` passe en 6.30.6, qui corrige une redirection ouverte pouvant mener à du XSS. `react-router` et `@remix-run/router` montent avec lui. Deux alertes sur `react-router` restent ouvertes : leur correctif demande la version 7, non décidée.
- **Lecture des CSV de preuve : `csv-parse` 7** — le paquet passe de la 5.6.0 à la 7.0.3, qui corrige un remplacement de prototype par les noms de colonnes (le code actuel n'utilisait pas les options concernées). Les CSV sont lus à l'identique, sauf deux cas : une colonne nommée `__proto__` est désormais conservée comme champ ordinaire au lieu d'être supprimée, et un BOM en tête de fichier n'entre plus dans le premier nom de colonne quand `trim` est actif (liste des connexions réseau). La lecture est un peu plus lente (environ 10 à 40 % sur 300 000 lignes). `npm audit` du backend : 9 → 8 alertes.
- **Identifiants `uuid` à jour** — `uuid` passe de la 9 à la 11.1.1, qui corrige un contrôle de bornes manquant dans les versions 3, 5 et 6 quand un tampon est fourni. Le code n'appelle que la version 4 sans argument, donc la faille n'était pas atteinte. La copie imbriquée de `dockerode` est alignée sur la même version par un `overrides`. `npm audit` du backend : 8 → 6 alertes.
- **Adresse d'Ollama vérifiée au démarrage** — le backend refuse de démarrer si `OLLAMA_URL` ne vise pas le réseau privé (boucle locale, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, `host.docker.internal` ou un nom de service sans point) ou n'utilise pas `http:`. `AI_ALLOW_EXTERNAL_OLLAMA=true` lève explicitement le blocage. C'est un garde-fou de configuration : il ne résout pas les noms DNS et ne remplace pas une règle réseau.
- **Effacement de l'historique et du contexte IA journalisé** — effacer l'historique de l'IA ou le contexte d'enquête d'une affaire écrit maintenant une entrée dans le journal d'audit (`ai_history_cleared` ou `ai_context_cleared`, avec l'affaire, l'auteur et le nombre de lignes, jamais le contenu). Le triage automatique filtre aussi ses lectures d'événements par affaire, en plus du `result_id`.
- **Outils de développement à jour (analyse CSS, surveillance de fichiers)** — `postcss-selector-parser` passe en 6.1.6 côté interface (corrige une complexité quadratique et une récursion non bornée) et `minimatch` en 11.0.9 sous `nodemon` côté serveur (corrige un déni de service par amplification). Ce sont des outils de développement, absents de l'image de production. Un paquet transitif s'ajoute côté serveur, `@isaacs/nonrecursive-glob-match`, et `minimatch` 11 demande Node 20 ou 22 et plus. `npm audit` du backend : 6 → 4 alertes.
- **Outils de test à jour (vitest 4)** — `vitest` passe en 4.1.12 côté interface, ce qui retire `tinypool` (deux alertes critiques : pollution de prototype menant à une exécution de code dans les options de worker), `@vitest/mocker` (lecture de fichiers arbitraires, injection de code) et la faille de `vitest` lui-même. Ce sont des outils de développement, absents de l'image de production. Deux petits paquets s'ajoutent (`obug`, `@standard-schema/spec`, licence MIT, sans dépendance) et dix sont retirés. Suite de tests inchangée : 1 948 tests passent.
- **Routeur et traductions de l'interface à jour (react-router 7, i18next 26)** — `react-router-dom` passe de 6.30.6 à 7.18.7 (corrige une redirection ouverte par antislash dans `Link` et `useNavigate`, et une injection de constructeur à la désérialisation d'erreurs), `i18next` de 23 à 26 et `react-i18next` de 14 à 17 (corrige une récursion sur les objets natifs dans `deepExtend`). L'application n'utilise que le routeur déclaratif (`BrowserRouter`, `Routes`, `Navigate`) et des traductions statiques : aucune adaptation du code n'a été nécessaire. Deux paquets d'exécution s'ajoutent (`cookie`, `set-cookie-parser`, licence MIT) et deux sont retirés. `npm audit` de l'interface : 0 alerte. 1 948 tests, build, contrôles du design et chargement dans un navigateur vérifiés.
- **Téléchargement de modèles d'IA sécurisé et catalogue selon le matériel (serveur)** — la route de téléchargement de modèles n'accepte plus n'importe quel nom : seuls les noms de la bibliothèque officielle d'Ollama passent, un nom de registre externe est refusé sauf réglage explicite (`AI_ALLOW_CUSTOM_REGISTRY=true`). Chaque téléchargement et chaque suppression de modèle est audité avant d'agir (si l'audit échoue, rien n'est fait), un seul téléchargement à la fois, et un disque trop plein ou un modèle trop gros pour la mémoire est refusé avec un message clair (le dépassement de mémoire peut être confirmé). Nouvelles routes administrateur : `/api/llm/hardware` (mémoire, cœurs, GPU, disque libre, version d'Ollama, modèles chargés) et `/api/llm/catalog` (22 modèles avec taille, contexte, capacités, licence et adéquation à la machine). Réglages optionnels : `AI_HOST_RAM_GB`, `AI_HOST_VRAM_GB`, `AI_HOST_DISK_FREE_GB`. Les licences ne sont marquées vérifiées que lorsqu'elles ont été lues sur la page du modèle. L'interface n'est pas encore branchée.
- **Garde des fournisseurs d'IA renforcée** — avant chaque appel externe, la garde relit en une requête l'affaire et son fournisseur lié : un fournisseur désactivé, détaché ou une affaire passée en confidentielle sont refusés même pour une requête déjà en cours (par exemple le second appel du mode agent). Un fournisseur résolu pour une affaire ne peut servir à aucune autre. Les messages d'erreur renvoyés au navigateur viennent d'une liste fermée, sans détail du fournisseur, ni adresse interne, ni message brut, y compris sur `/api/llm/analyze` et l'historique du chat. Une erreur d'outil du mode agent n'est plus recopiée dans le prompt. Un message de chat de plus de 8 000 caractères est refusé.
- **Ollama public traité comme externe** — si `OLLAMA_URL` pointe vers un hôte public (`AI_ALLOW_EXTERNAL_OLLAMA=true`), Ollama est gardé et audité comme un fournisseur externe : une affaire confidentielle ou sans autorisation reçoit un refus, et `/api/llm/analyze` est refusé. Auparavant ces données partaient en clair sans contrôle ni audit.

## [0.10.0] — 2026-11-21

Première version numérotée depuis 0.9.11. Elle regroupe tout ce qui a été livré du 14 août au 21 novembre 2026. La version est désormais unique : le fichier `VERSION` fait foi pour le backend, le frontend, l'API de santé, l'installeur et les README.

### Added

- **Version applicative unique** — `VERSION` à la racine, reporté par `bash version.sh set X.Y.Z` et contrôlé par `bash version.sh check` : package.json, README, entrée du changelog et tag Git éventuel. `update.sh` s'arrête avant toute modification si la version est incohérente
- **Mise à jour sans perte** — `update.sh` (et `update.ps1`) contrôle l'environnement, construit pendant que l'ancienne version tourne, vérifie la chaîne d'audit, sauvegarde et contrôle la base avant les migrations, puis inscrit la mise à jour au journal d'audit avec une ancre à vérifier la fois suivante
- **Outil de sauvegarde restic** — `backup.sh` sauvegarde la base et les volumes de preuves, vérifie et restaure sans jamais toucher aux volumes de production
- **Contrôles d'intégrité des preuves** — un contrôle se lance depuis un dossier ou une preuve, progresse en temps réel et s'inscrit dans la chaîne d'audit ; un contrôle nocturne est disponible (désactivé par défaut)
- **Inventaire de stockage** — `backend/scripts/storageInventory.js` rapproche les fichiers sur disque des preuves en base et signale les orphelins, y compris dans `/app/temp`
- **Purge des fichiers temporaires** — la destruction d'un dossier efface aussi, en 8 passes, ses sorties de parsing, ses résultats Hayabusa et ses uploads mémoire laissés dans `/app/temp`. Un balayage tourne au démarrage puis toutes les 6 heures et inscrit chaque retrait au journal d'audit avant et après l'effacement
- **Contrôle de parité du schéma** — à chaque mise à jour, les colonnes de la base sont comparées à celles d'une installation neuve (`db/schema.columns`), et toute colonne absente est signalée
- **Rédaction depuis le carnet** — l'écran de rédaction place le carnet à côté des sections du rapport ; le brouillon IA s'appuie sur le carnet ; le PDF porte une annexe « Sources » vérifiée en base
- **Verdicts de chasse** — un verdict se pose sur le couple (dossier, règle), épingle l'empreinte de la règle et devient périmé si elle change ; les hits de chasse sont déposés de façon persistante sur les lignes de timeline
- **Import plus robuste** — la chaîne d'import survit au rechargement de la page, plusieurs preuves s'envoient ensemble, le panneau d'import montre les vrais journaux du serveur, et un parsing interrompu par un redémarrage reprend
- **Conservation des archives d'origine** — l'archive d'une collecte importée est gardée pour que son empreinte reste vérifiable

### Changed

- **Retrait des utilisateurs au lieu de leur suppression** — supprimer un compte le retire définitivement : sessions et jetons révoqués, mot de passe inutilisable, profil anonymisé, ancien nom libéré. L'audit et le travail d'enquête restent attribués au compte ; les noms commençant par `deleted-` sont réservés
- **Les migrations SQL sont l'unique source du schéma** — le backend ne crée plus de table ni de colonne au démarrage ; `bash db/migrate.sh` est obligatoire à chaque mise à jour, ce que fait `update.sh`
- **Image backend** — Debian 13, sans npm, chaque outil épinglé et vérifié par empreinte au build ; un téléchargement raté fait échouer le build
- **Outils Zimmerman** — passage à .NET 10, puis à la version 2026.11 après comparaison de leur sortie sur des échantillons publics (sortie identique, une colonne `ResidentDataDecoded` en plus pour MFTECmd, deux maps EvtxECmd) ; le volume des outils est resynchronisé au démarrage et l'ancien jeu conservé
- **Compilateur Sigma vers SQL** — la grammaire des conditions est analysée au lieu d'être reconnue par motif ; aucune règle ne compile plus vers `TRUE` ; une règle illisible est refusée, jamais exécutée ; l'attribution MITRE vient du YAML de la règle
- **Carte réseau** — registre des liaisons, colonnes de zone déduites et déclarées, en-tête unifié ; le mode cas est toujours limité à une collecte
- **Super Timeline** — le tri serveur couvre les 13 colonnes de la grille, la bascule « dédoublonner » est retirée, une troncature de facette se voit à l'écran
- **Ingestion** — une ingestion CSV conserve toutes les colonnes ; une sous-famille d'artefact devient un type à part entière ; l'empreinte de déduplication identifie une ligne par son contenu (sauf EVTX et MFT), ce qui rend environ 9 300 événements perdus sur un dossier de référence
- **Onglets des collectes** — les onglets qui ne tiennent pas passent dans un menu « Plus »
- **CyberChef traduit** — la page s'affiche en français et en anglais
- **README** — les liens vers la documentation locale sont retirés ; tests et CI restent sur les postes des mainteneurs

### Security

- **Accès par dossier sur chaque identifiant** — preuves, parsing, uploads, listes, triage, timeline, VolWeb et chat vérifient l'accès au dossier de l'objet visé, en lecture comme en écriture
- **Sessions** — revalidées à chaque requête, révocation durable en base même pendant une panne Redis, utilisateurs révoqués déconnectés en temps réel
- **Chaîne d'audit** — infalsifiable de bout en bout avec une clé dédiée (`AUDIT_HMAC_KEY`) et sa rotation ; les actions critiques sont auditées dans leur transaction
- **Exports** — l'export anonymisé ne contient plus de table de ré-identification ; les formules sont neutralisées dans les exports CSV
- **Durcissements** — uploads liés à leur propriétaire et à leur dossier, changement d'enquêteur réservé à admin et team_lead, serveur statique confiné à son répertoire, liens du chat IA et de VolWeb filtrés, Markdown du carnet échappé, lectures et recherches de fichiers de collecte auditées
- **Conteneurs et dépendances** — images épinglées par digest, MinIO limité à l'hôte local, dépendances vulnérables mises à jour
- **Effacement** — la destruction d'un dossier efface tout son stockage ; un fichier creux n'est réécrit que sur ses blocs réellement écrits

### Fixed

- **Colonnes d'enrichissement des IOC** — absentes sur les installations existantes malgré leur migration ; elles sont rétablies, ce qui répare l'export du manifeste de legal hold et l'enrichissement des IOC
- **Confirmation d'un IOC** — elle échouait toujours, faute de colonne `notes`
- **Suppression d'un utilisateur** — elle échouait dès que le compte avait servi
- **Tableau de bord et triage** — une requête en échec renvoyait des zéros sans rien signaler ; elle renvoie maintenant une erreur journalisée
- **Rapport PDF** — il affirmait « Intégrité vérifiée » sans rien vérifier ; il affiche maintenant le dernier contrôle réel de chaque preuve
- **Scans YARA** — un scan qui n'a lu aucun fichier n'est plus présenté comme « sain » ; 65 règles qui ne compilaient pas sont désactivées et les règles dépendantes réparées
- **Parseurs** — un parseur qui sort en 0 sans écrire de CSV est en échec ; un parse CatScale sans preuve liée est refusé ; la source amcache est renseignée
- **Elasticsearch** — la pagination PIT et l'export CSV en flux ne lisent plus un index incomplet
- **Staging de parsing** — deux fichiers de même nom ne s'écrasent plus
- **Résultats de CyberChef** — les opérations sur octets bruts (NTLM, hachage de données décodées, décodages) donnaient des résultats faux sans erreur

### Migrations

Version applicative et schéma évoluent séparément : ces migrations s'appliquent avec `bash db/migrate.sh` (lancé par `update.sh`), dans l'ordre de `db/migrations.manifest`.

- `20260814090000_ingestion_files_coverage_status.sql`
- `20260818150000_collection_timeline_nullable_timestamp.sql`
- `20260910120000_catscale_state_event_time.sql`
- `20260915160000_collection_timeline_proc_files_index.sql`
- `20260915173000_case_deletion_operations.sql`
- `20260917120000_ingestion_files_parsed_empty.sql`
- `20260923150000_parse_queue.sql`
- `20260924160000_case_notebooks.sql`
- `20261103120000_runtime_schema_authority.sql`
- `20261103130000_audit_key_version.sql`
- `20261104100000_session_version.sql`
- `20261121120000_users_deleted_at.sql`
- `20261121130000_iocs_enrichment_and_notes.sql`

---

## [2026-08-13]

### Added (Ingestion & Forensic Coverage)

- **Pipeline d'ingestion centré sur les preuves** — les archives et arborescences sont désormais parcourues, classifiées et suivies fichier par fichier. La déduplication tient compte de la preuve, du hash, du parseur et de sa version ; l'état reste explicite jusqu'à l'émission de `evidence:ready`
- **Threat hunting automatique après ingestion** — une preuve prête peut déclencher le hunt complet en arrière-plan via BullMQ. Les exécutions sont persistées dans `hunt_runs`, protégées contre les doublons par cas et restent consultables après un redémarrage
- **Matérialisation dans la Super Timeline** — les résultats des parseurs sont injectés dans `collection_timeline`, ce qui rend les événements ingérés visibles dans la timeline et réellement exploitables par les détecteurs SQL
- **Prise en charge des collections mixtes brutes + CSV** — les artefacts natifs sont analysés en priorité, puis les CSV complètent uniquement les types qui n'ont produit aucun résultat. Les mappings sont dérivés du registre d'artefacts, avec une déduplication fondée sur la colonne temporelle effectivement résolue
- **Journal de parsing exploitable** — la page des logs expose les décisions d'import CSV, les raisons précises des fichiers ignorés et permet d'exporter le journal d'exécution
- **Détection de plateforme** — la plateforme d'une collection importée est détectée et persistée afin d'appliquer les parseurs, règles et vues adaptés
- **Couverture Linux CatScale** — les champs forensiques importants sont promus en colonnes structurées, l'ancrage temporel a été fiabilisé et cinq packs de détection Linux couvrent l'accès, l'accès aux identifiants, l'évasion, l'exécution et la persistance

### Added (Investigation & Collaboration)

- **Kanban d'investigation** — les étapes d'une enquête peuvent être organisées par statut (`todo`, `doing`, `done`, `blocked`) avec glisser-déposer, mise à jour optimiste et synchronisation avec le suivi de workflow existant
- **Catalogue DFIQ complet** — les scénarios, facettes, questions et approches DFIQ sont disponibles dans l'espace d'investigation, avec création de questions personnalisées et rattachement aux preuves du dossier
- **Rapports collaboratifs en temps réel** — les brouillons utilisent Yjs, sont persistés côté serveur et se resynchronisent après une reconnexion pour permettre l'édition simultanée sans écrasement
- **Super Timeline enrichie** — ajout des recherches sauvegardées, d'une vue de contexte autour d'un événement et de la comparaison entre deux timelines par preuve ou par hôte
- **Actions d'enquête depuis la carte réseau** — un artefact réseau peut ouvrir son événement dans la timeline, devenir un IOC ou être épinglé comme finding sans quitter le flux d'analyse
- **Temps réel par dossier** — les événements de preuve, parsing, timeline, rapport et réseau utilisent des rooms Socket.IO cohérentes et filtrées selon les droits d'accès au cas

### Changed (Threat Hunting & Interface)

- **Refonte complète du Threat Hunting** — les six onglets ont été reconstruits sur un langage visuel commun, avec des tables Sigma et YARA plus lisibles, des états cohérents et des filtres plus faciles à comprendre
- **Contexte Sigma enrichi** — les métadonnées des règles sont persistées et rétro-remplissables ; la taille d'échantillon d'un hunt est conservée pour interpréter correctement les résultats
- **Design system unifié** — adoption locale des familles IBM Plex, nouveaux composants `DataTable` et `ScopeBar`, styles globaux harmonisés et contrôles automatiques de cohérence visuelle et i18n
- **Documentation remaniée** — README, feuille de route, guide de sécurité et tutoriels français/anglais ont été alignés sur les parcours et fonctionnalités actuels

### Added (Lateral Movement)

- **Propagation latérale dérivée du réseau** — la vue « Propagation Latérale » construit désormais des arêtes depuis `network_connections` (imports PCAP / CSV), et plus seulement depuis les events de logon Windows EVTX. Les connexions internes↔internes sur les protocoles latéraux (SMB 445, NetBIOS 139, WMI/RPC 135, RDP 3389, WinRM 5985/5986, SSH 22, VNC 5900) sont injectées dans le graphe latéral, de sorte qu'un cas alimenté uniquement par un PCAP fait apparaître le pivoting au lieu d'une vue vide (`backend/src/services/lateralMovementService.ts`, `backend/src/routes/cases.js`)
- **Origine des arêtes** — chaque arête latérale porte une `origin` (`evtx` / `network` / `both`) ; les arêtes réseau s'affichent en pointillés avec une couleur par protocole et une entrée de légende dédiée (`frontend/src/components/network/LateralMovementD3.jsx`)
- **Facteurs de score réseau** — un nœud atteint via RDP/SSH/VNC gagne un facteur « Accès distant réseau » (+10) ; un nœud n'ayant que des preuves réseau est marqué « Preuve réseau seule (non confirmée par auth) »

### Security

- **RBAC homogène sur les dossiers** — les routes REST et les handlers Socket.IO liés à un cas vérifient désormais systématiquement que l'utilisateur peut y accéder, y compris pour le chat, les rapports, le parsing et la carte réseau
- **Confinement des fichiers téléversés** — les noms provenant des uploads sont normalisés avant toute construction de chemin afin de bloquer les traversées de répertoires sur les anciens flux d'import
- **Journal d'audit chaîné** — chaque entrée est liée cryptographiquement à la précédente ; une suppression ou une altération de l'historique devient détectable depuis l'interface d'administration
- **Migrations canoniques et contrôle du schéma** — le démarrage Linux et Windows suit le même manifeste de migrations et les routes dépendantes refusent de fonctionner lorsqu'un schéma requis est incomplet

### Fixed

- **Messages de connexion localisés** — l'API d'authentification renvoie des codes d'erreur stables ; l'interface traduit correctement les identifiants invalides, comptes verrouillés ou désactivés et limitations de débit, sans afficher un message anglais brut
- **Carte réseau plus robuste** — les layouts sauvegardés dégénérés sont rejetés et l'ancien graphe D3 inutilisé a été retiré, ce qui évite les cartes comprimées ou illisibles au chargement
- **Collections extraites lisibles** — les permissions des fichiers extraits sont corrigées et les erreurs `EACCES` ne sont plus masquées comme de simples fichiers absents
- **Navigation des collections** — les routes enfants statiques s'affichent à nouveau grâce au rétablissement de l'outlet dans le layout de collection
- **Détection Windows fiable** — les détecteurs acceptent les variantes `EventId` et `EventID`, évitant de manquer silencieusement les événements produits par EvtxECmd
- **Dédoublonnage CSV/native cohérent** — le hash est calculé à partir de la colonne temporelle réellement sélectionnée, ce qui évite de réimporter le même événement sous deux formes

### Changed (Runtime & Repository)

- **Socle d'exécution modernisé** — les images et dépendances backend/frontend ont quitté leurs versions en fin de vie
- **Démarrage de base de données simplifié** — la création des structures de timeline a été déplacée vers les migrations de démarrage, tandis que la gestion des archives a été extraite du routeur de collection
- **Dépôt public assaini** — les sauvegardes de sources, échantillons de preuves et outils internes ne sont plus suivis ; le dépôt publié se concentre sur le code et les ressources nécessaires au produit

---

## [0.9.11] — 2026-05-05 — AI Engine Overhaul, Forensics Agents & Network Map Rebuild

### Added (AI Engine — Architecture)

- **`aiRouter.ts` — new Ollama orchestration layer** (`backend/src/services/aiRouter.ts`) — replaces the naive `isAvailable()` env-var check with a real HTTP probe against `/api/tags`; 60 s cached `OllamaStatus` with model tier detection (`fast` < 7 B / `standard` 7–13 B / `deep` ≥ 14 B); `selectModel(tier)` picks the best installed model for the requested tier with graceful fallback; `invalidateCache()` for admin-panel model pulls
- **`/api/chat` migration** — replaced `/api/generate` (single-turn completion) with Ollama's `/api/chat` (messages array); conversation history (last 10 turns) is now included in every request, enabling genuine multi-turn forensics dialogue; history is fetched **before** saving the new user message to avoid duplication
- **Qwen 3.5 thinking mode** — `/think` or `/no_think` prefix injected into the system message; the stream parser separates `<think>…</think>` tokens and emits them as `{ reasoningToken }` SSE events so the frontend can render the model's chain-of-thought in a collapsible panel
- **SSE keepalive during inference** — a `setInterval` ping every 5 s prevents Traefik's `responseHeaderTimeout` from closing the connection before the first token on slow 14 B models
- **`GET /llm/status`** — new endpoint returning `{ reachable, models[], tier, preferred: { fast, standard, deep } }`; admin panel now shows which model tier is active and which specific model will handle the next request
- **Model tier detection** (`aiRouter.ts`) — parameter count parsed from model name (`qwen3.5:14b` → 14 B); `probe()` returns `preferred` map with the best available model per tier; `selectModel()` falls back gracefully when a tier is not installed

### Added (AI Engine — Features)

- **3 Forensics Agents** (`backend/src/services/aiService.ts`) — inspired by My_AI's domain-specific temperature-tuned agents:
  - `triage` (temp 0.1) — verdict in 5 lines max: CRITICAL/HIGH/MEDIUM/LOW/BENIGN + MITRE ID + one action; zero creativity, maximum precision for rapid classification
  - `analysis` (temp 0.3) — 4-section deep dive: Observation → Hypothèse → ATT&CK Techniques → Recommandations
  - `narrative` (temp 0.5) — executive/legal-quality prose: résumé exécutif + chronological narrative + impact + recommendations; jargon explained inline
- **Analyst Feedback / RLHF-lite** — 👍 / 👎 buttons on each completed assistant message; stored in new `ai_feedback` table (`case_id UUID`, `user_id`, `rating SMALLINT CHECK IN (-1,1)`, `agent_type`, `model`, `msg_ref`, `created_at`); togglable (click again to un-record); fires `POST /cases/:caseId/ai/feedback` asynchronously without blocking the UI
- **Admin active-model selector** (`frontend/src/pages/AdminPage.jsx`) — new accent-bordered "Modèle actif" card above the test section; dropdown of all installed models + "Définir" button with 2.5 s "✓ Enregistré" confirmation; choice persisted to `localStorage` key `heimdall.ai.activeModel`; copilot modal initialises from this key (prefers stored value if model is still installed, falls back to first available model otherwise)
- **Agent selector chips in copilot** (`AiCopilotModal.jsx`) — ⚡ Triage / 🔍 Analyse / 📄 Rapport chip bar in the footer; active chip highlighted in accent colour; chips disabled while streaming; `agentType` forwarded in the stream request body
- **Default model changed to `qwen3.5:4b`** — optimised for analyst machines without a high-end GPU (3 GB VRAM, CPU-friendly); configurable via `AI_MODEL` env var; `.env.example` updated

### Changed (AI Engine)

- `aiService.ts` no longer imports `http` directly — all Ollama HTTP calls delegated to `aiRouter.ts`; file is now purely DFIR context-building + conversation orchestration
- `chat()` and `chatStream()` accept two new optional parameters: `thinkingMode: ThinkingMode` (default `'no_think'`) and `agentType: AgentType` (default `'analysis'`); both endpoints in `ai.ts` destructure these from the request body

### Added (MODEL_CATALOG)

- `qwen3.5:4b` — tagged `recommandé`, 2.6 Go, Heimdall default
- `qwen3.5:7b` — tagged `qualité`, 4.7 Go
- `qwen3.5:14b` — tagged `deep`, 9 Go, thinking mode recommended
- `qwen2.5:7b` retained as "génération précédente — stable et éprouvé"
- New tag colour `'deep': '#e879f9'` added to `TAG_COLOR`

### Added (Network Map — Bug Fixes)

- **Sysmon EID 3 source IP extraction fixed** (`backend/src/routes/network.js`) — the graph query was using `raw->>'Computer'` (machine hostname) as the source IP; Sysmon EID 3 stores the actual source IP in `raw->>'SourceIp'`; the new COALESCE priority: `SourceIp → src_ip column → SourceAddress → host_name → Computer → 'local'`; this fix unblocks network graph population for every EVTX-based case
- **`DestinationHostname` preferred over raw IP for destination nodes** — `DestinationHostname` (resolved domain name, e.g. `c2.evil.com`) is now the first option in the dst COALESCE chain; nodes show meaningful hostnames instead of raw IPs, making the graph immediately more readable for analysts
- **`DestinationIp` / `dst_ip` column added to filter condition** — the `WHERE` clause now also triggers on the structured `dst_ip INET` column, catching parsers that populate the column directly rather than raw JSON

### Added (Network Map — New Features)

- **Process name on edges** — `raw->>'Image'` (Sysmon EID 3 initiating process) extracted as `process_name` and stored in `edge.processes[]` (max 5 per edge to keep payload small); displayed as a purple `⚙ powershell.exe` chip in the event list when clicking a node
- **Time-range filter** — `from_ts` / `to_ts` ISO timestamp parameters accepted by `GET /network/:caseId/graph-data` and `GET /network/:caseId/beacons`; frontend: two `datetime-local` inputs in the graph toolbar with a clear button; changing the range re-fetches both the graph and beacons; params appended dynamically to avoid renumbering existing SQL `$N` placeholders
- **Beaconing detection endpoint** (`GET /network/:caseId/beacons`) — CTE with `LAG()` window function computes inter-connection intervals per `(src, dst, port)` group; pairs with CV (stddev/avg) < 0.35 and ≥ 5 events returned with `beacon_score = (1 − CV) × 100`; score 95+ = clock-regular C2 beacon; includes `processes[]`, `interval_avg_sec`, `first_seen`, `last_seen`
- **Beacon visualisation** (`NetworkGraphD3.jsx`) — beacon edges rendered in dashed orange (#f97316) instead of blue; dashed orange ring drawn around both endpoints of a beacon pair; beacon chip in node panel: `📡 beacon 91% · ∅300s`; beacon count chip in toolbar: `📡 3 beacons détectés`; beacons loaded in parallel with the graph on mount and re-fetched on time filter change
- **DGA score on domain nodes** — `computeDgaScore()` (Shannon entropy + consonant ratio + length + digit count + pattern) called inline when building `nodeMap`; score stored as `node.dga_score`; domains scoring ≥ 70 auto-flagged `is_suspicious = true`; red dashed outer ring on domains ≥ 60; `DGA 82%` chip in node side panel
- **Truncation warning** — `buildNetworkGraph()` returns `{ truncated: bool, limit: 500 }`; frontend shows an amber warning bar below the toolbar when the cap was hit; advises using the time filter or evidence filter to isolate a window; LIMIT raised from 300 → 500
- **`/graph-data/events` enriched** — side panel events now include `process_name` (from `raw->>'Image'`), `dst_port`, `protocol`; node lookup also searches `src_ip::text` and `dst_ip::text` columns so Sysmon-parsed rows with structured INET columns are found correctly
- **`networkAPI.beacons(caseId, params)`** added to `frontend/src/utils/api.js`

### Database Migrations

- `db/migrate_v2.27.sql` — `ALTER TABLE workbench_evidence_pins/audit ALTER COLUMN … TYPE UUID` hotfix for existing deployments (also in v1.0.0 — repeated here for completeness)
- `ai_feedback` table — inline migration in `server.js`: `id BIGSERIAL`, `case_id UUID`, `user_id UUID`, `rating SMALLINT CHECK IN (-1,1)`, `agent_type VARCHAR(32)`, `model VARCHAR(100)`, `msg_ref TEXT`, `created_at TIMESTAMPTZ`; GIN index `idx_ai_feedback_case` on `case_id`

---

## [0.9.10] — 2026-05-05 — Production Hardening: Codebase Audit, Docker Stack & Traefik TLS

### Fixed (Codebase Health Check — Critical)

- **[C-1] DB: UUID/INTEGER type mismatch on evidence-pin tables** — `migrate_v2.25.sql` declared `case_id` / `pinned_by` / `actor_id` as `INTEGER` while `cases.id` and `users.id` are `UUID`; every INSERT to `workbench_evidence_pins` and `workbench_evidence_audit` threw a PostgreSQL FK violation, silently breaking the entire Evidence Bridge and hash-chain ledger; fixed column types to `UUID` in the `CREATE TABLE` blocks; new `db/migrate_v2.27.sql` applies `ALTER TABLE … ALTER COLUMN … TYPE UUID` for existing deployments
- **[C-2] Frontend TypeScript: `react-window` undeclared + missing `@types`** — `react-window` was consumed by `ParserConsole.tsx:9` but absent from `package.json`; `@types/react-window` was not installed; `npm run typecheck` exited with code 2 (`TS7016`); added `react-window ^1.8.8` to dependencies and `@types/react-window ^1.8.8` to devDependencies; also added missing `width="100%"` prop to the `<FixedSizeList>` call (`ParserConsole.tsx:394`) which caused a second `TS2769` overload error once types were resolved; `npm run typecheck` now exits 0
- **[C-3] Frontend: `"Bearer null"` Authorization header** — `localStorage.getItem('heimdall_token')` returns `null` when the token is absent; `Authorization: \`Bearer ${token}\`` produced the literal string `"Bearer null"` instead of an omitted header, causing hard-to-diagnose 401s; fixed with a conditional spread at both call sites (`ParserConsole.tsx:137` and `:229`)

### Fixed (Codebase Health Check — High)

- **[H-2] Duplicate CSS object keys in three JSX files** — `border: 'none'` + `borderTop` declared twice on the same style object in `Layout.jsx:323`; `alignItems: 'center'` declared twice in `CaseDetailPage.jsx:762`; `border: 'none'` + `border: \`1px solid …\`` declared twice in `SuperTimelineWorkbench.jsx:3037`; JS engines silently use the last value, masking intent; duplicate keys removed from all three files; Vite build no longer emits duplicate-key warnings
- **[H-3] Stale `onSuccess` closure in `ParserConsole` socket callback** — `useCallback` for `parser:status` event closed over the `onSuccess` prop but only listed `[appendLog]` as a dependency; after a parent re-render changed `onSuccess`, the callback held a stale reference; added `onSuccess` to the dependency array (`ParserConsole.tsx:178`)
- **[H-4] Missing `AbortController` on fetch calls in `ParserConsole`** — two fetch chains (mount-time evidence/parser list, `handleRun` button) had no abort mechanism; on component unmount mid-request, React logged state-update-on-unmounted-component warnings; added `AbortController` with `return () => controller.abort()` cleanup to the mount `useEffect`; added `runControllerRef` (aborted on re-run and on component unmount via a dedicated cleanup `useEffect`) to the `handleRun` callback; abort errors are now silently swallowed and do not trigger the error branch

### Added (Docker Infrastructure Hardening)

- **Backend Dockerfile multi-stage build** — split the 162-line single stage into `tool-fetcher` (downloads .NET 9, 15 Zimmerman ZIPs, Hayabusa) + `runtime` (system deps, Python, copies tools from Stage 1, Node app); Stage 1 is Docker-layer-cached independently from source code; iterative rebuild time reduced from ~20 min to ~3 min on code changes; base image remains `node:20-bookworm-slim` (Alpine incompatible with .NET 9 + tshark + yara due to musl libc)
- **Resource limits on all 16 services** — `deploy.resources.limits` + `reservations` added to every service in `docker-compose.yml`; limits are tuned to DFIR workloads: `huginn` (BullMQ worker) 4 CPU / 8 GB, `hel-worker` (Volatility 3) 4 CPU / 12 GB, `hel-worker-yara` (YARA scan) 1 CPU / 6 GB, `odin` (backend) 2 CPU / 4 GB, `yggdrasil` (Postgres) 2 CPU / 4 GB; prevents a runaway Volatility job from OOM-killing the host
- **Healthchecks for 5 previously unmonitored services** — `odin` (backend): `curl -sf http://localhost:4000/api/health`; `huginn` (worker): process presence check via `ps`; `bifrost` (reverse proxy): `wget http://localhost:8080/ping`; `hel-api` (volweb-backend): `curl http://localhost:8000/`; `muninn` (PgBouncer): `pg_isready`; all services now have `service_healthy` conditions wired up the dependency chain
- **Dependency chain hardening** — `bifrost` (reverse proxy) now waits for `backend: service_healthy` and `frontend: service_healthy` before starting; `hel-worker` and `hel-worker-yarascan` now wait for `volweb-backend: service_healthy`; removes race-condition window where workers started before their upstreams were ready
- **3-network isolation** — replaced single flat `aesir-net` with `frontend-net` (Traefik ↔ frontend only), `heimdall-net` (all Heimdall internal services), `volweb-net` (isolated VolWeb stack); `frontend` (asgard) is on `frontend-net` only and cannot reach PostgreSQL or Redis directly; `db`, `redis`, `minio` are on both `heimdall-net` and `volweb-net` as shared infrastructure
- **PgBouncer `muninn`** — new `bitnami/pgbouncer:1.23.1` service in transaction pool mode; 200 virtual client connections multiplexed to 25 real PostgreSQL connections; `backend` and `worker` now use `DB_HOST=pgbouncer` instead of `DB_HOST=db`; prevents `max_connections` saturation under concurrent parsing + Volatility + AI analysis; VolWeb continues using `DB_HOST=db` directly (Django ORM compatibility)
- **BullMQ queue hardening** (`backend/src/config/queue.ts`) — `attempts` raised from 1 → 3 with exponential backoff (5 s → 10 s → 20 s); `timeout: 30 * 60 * 1000` hard-kills stuck jobs after 30 minutes; `removeOnComplete` / `removeOnFail` now include TTL (`age: 86400` / `age: 7 * 86400`) preventing unbounded queue growth
- **BullMQ job progress reporting** (`backend/src/workers/parserWorker.ts`) — `makeEmitterIO()` now intercepts `parser:status` socket events and mirrors `recordCount` into `job.updateProgress()`; BullMQ admin dashboard and future polling clients can track live ingestion progress with zero changes to `parserService.ts`
- **Infrastructure roadmap** — `tasks/docker_infrastructure_roadmap.md` documenting all changes, resource limit table, PgBouncer rationale, and architectural pitches (Traefik TLS, Prometheus + Grafana observability)

### Added (Traefik v3 — Automatic TLS)

- **Traefik v3.0 replaces nginx as reverse proxy** — `bifrost` container now runs `traefik:v3.0` instead of `nginx:alpine`; static config at `docker/traefik/traefik.yml`; hot-reloaded dynamic config at `docker/traefik/dynamic/config.yml`; Docker socket mounted read-only (`:ro`) — sufficient for label discovery, improves security posture
- **Automatic Let's Encrypt TLS** — TLS challenge resolver configured; on first start with a public domain + reachable ports 80/443, Traefik issues and renews certificates with zero manual steps; falls back silently to an internal self-signed cert for `localhost` or private networks; `letsencrypt_data` named volume persists `acme.json` across container restarts; HTTP → HTTPS permanent redirect on entrypoint `web` (:80)
- **4-router backend routing with priorities** — `heimdall-auth` (priority 30, `PathPrefix(/api/auth)`) uses `auth-ratelimit@file` (5 req/min, burst 3 — brute-force protection); `heimdall-socket` (priority 20, `PathPrefix(/socket.io)`) has no rate limit and passes WebSocket upgrades transparently; `heimdall-api` (priority 10, `PathPrefix(/api)`) uses `api-ratelimit@file` (30 req/s, burst 50); `heimdall-frontend` (priority 1, catch-all `Host()`) serves the React SPA
- **`heavy@file` serversTransport** — 7200 s `responseHeaderTimeout` + 3600 s `readIdleTimeout` for forensic upload operations (10 GB+ collection imports, 5 GB memory dumps, Volatility analysis triggers); all backend routes use this transport, matching the previous nginx `proxy_read_timeout 7200s` behaviour on heavy endpoints
- **`security-headers@file` middleware** — HSTS (1 year, includeSubDomains, preload), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` (geolocation/mic/camera/payment/usb blocked), CSP, server identity header stripped; applied to all 4 routers
- **TLS hardening** — `docker/traefik/dynamic/config.yml` sets TLS 1.2 minimum and a modern cipher suite (ECDHE-ECDSA/RSA + AES-256-GCM / AES-128-GCM / ChaCha20-Poly1305); disables legacy RC4 / 3DES / CBC suites
- **Per-container network routing** — `traefik.docker.network=heimdall-net` on backend, `traefik.docker.network=frontend-net` on frontend; Traefik uses the correct IP for each container across the multi-network topology; no global network restriction needed in the Docker provider
- **`.env.example` updated** — `DOMAIN` (default `localhost`) and `ACME_EMAIL` (default `admin@heimdall.local`) documented; production deployment requires only updating these two variables

### Dependencies

- `react-window ^1.8.8` added to `frontend/package.json` dependencies (was transitive-only, now explicit)
- `@types/react-window ^1.8.8` added to `frontend/package.json` devDependencies

### Database Migrations

- `db/migrate_v2.27.sql` — hotfix: `ALTER TABLE workbench_evidence_pins ALTER COLUMN case_id TYPE UUID`, `ALTER COLUMN pinned_by TYPE UUID`; `ALTER TABLE workbench_evidence_audit ALTER COLUMN case_id TYPE UUID`, `ALTER COLUMN actor_id TYPE UUID`; repairs existing deployments that ran the original v2.25 migration with incorrect INTEGER FK types

---

## [0.9.9] — 2026-04-19 — Automated Threat Engine & Greyware Tagging

### Added
- **Threat Engine v2.26** (`backend/src/services/threatEngine.js`) — YAML-driven rule engine with `all/any/none` boolean AST, leaf ops `eq/neq/in/gte/lte/contains/icontains/regex/iregex`; artifact/event-id bucketed matcher runs in the ingest hot path (target ≤ 5 µs/record); mtime-cached hot-reload from `backend/config/threat_rules/*.yaml`
- **5 rule packs (61 rules)** — `rmm.yaml` (8: AnyDesk, TeamViewer, Atera, ScreenConnect, Splashtop, AeroAdmin, ConnectWise, RemotePC → Greyware/T1219), `anti_forensics.yaml` (8: log clear 1102/104, vssadmin/wbadmin delete, wevtutil cl, fsutil usn, cipher /w, bcdedit recovery, timestomp → Critical/High), `lolbin.yaml` (20: certutil/bitsadmin/regsvr32 Squiblydoo/mshta/rundll32 script/wmic/installutil/cmstp/msbuild/msiexec_remote/forfiles/pcalua/odbcconf/ieexec/hh/xwizard/presentationhost/pubprn_vbs/mavinject/powershell_encoded → T1218), `credential_access.yaml` (10: mimikatz/lsass access EID 10/dcsync/shadow creds/SAM dump/NTDS.dit/secretsdump/lazagne/kerberoasting burst/skeleton key → T1003), `persistence.yaml` (15: Run keys, Startup LNK, schtasks, service 7045, WMI event sub, BITS, logon scripts, IFEO accessibility, COM hijack, Winlogon tamper, Active Setup, DLL search order, Domain Admins add 4732/4728/4756, At legacy, service binpath shell → T1547/T1546/T1053/T1543/T1574/T1098)
- **DB migration `db/migrate_v2.26.sql`** — `collection_timeline.detections JSONB`, GIN `jsonb_path_ops` index, partial index for hits-only filter
- **Ingest wiring** (`backend/src/routes/collection.js:extractForensicFields`) — engine evaluates each record; matched rule tags auto-merged into `tags[]`; `detections[]` persisted to DB via extended COPY batch (29 columns)
- **Timeline query params** — `?detections=hits_only`, `?detection_severity=critical|high|medium|greyware`, `?detection_category=rmm|lolbin|...`; all force the Postgres path with safe `jsonb @>` containment filters
- **`GET /api/collection/:caseId/detections/summary`** — returns `{ total, by_severity, by_category, top_rules[10] }` via `jsonb_array_elements` + window functions; feeds the detection summary tile
- **Super Timeline UI** — new `🎯 Detections` column (severity-ranked pills: CRIT/HIGH/MED/GREY with per-rule tooltip showing name + MITRE); 3px left-border accent now honors the highest detection severity per row (no full-row neon — "No Christmas Tree rule"); filter drawer gains `🎯 Hits uniquement` toggle + sévérité-min dropdown
- **Detection summary banner** — Timeline tab banner showing total hits + per-severity chips + top-3 rule names; auto-fetches `/detections/summary` on tab mount
- **Architecture doc** — `tasks/threat_engine_architecture.md` (Phase 2 deliverable) locking v1 scope at 5 packs / ~60 rules

## [0.9.8] — 2026-04-18 — Evidence Bridge & Analyst Review Foundation

### Added
- **Evidence Bridge** — persistent store (`frontend/src/state/evidenceBridge.js`, Zustand + `localStorage` key `heimdall.evidenceBridge.v1`) sharing pinned forensic rows between Super Timeline and analyst review; keyed by `caseId`, capped at 500 pins/case, dedup on `collection_timeline_id`
- **Super Timeline → Pin UX**
  - Cell right-click menu gains "📌 Épingler la preuve" (purple accent, with already-pinned / max-pins guards + toast feedback)
  - New keyboard shortcut `P` on the focused row for one-key pinning
- **Pinned-row focus round-trip** — `/super-timeline?caseId=<id>&focus=<collection_timeline_id>` resolves the pinned row in `colFilteredRecords`, auto-expands its ancestor groups if grouping is active, scrolls via `rowVirtualizer.scrollToIndex(..., { align: 'center' })`, opens the details panel, and toasts "🎯 Ligne épinglée localisée"; the "↗ Timeline" button now uses this URL
- **Pinned evidence tab** (`/cases/:id/workbench`) — new top-level tab in `CaseDetailPage` with Pin icon + pink count badge
  - `WorkbenchEvidenceTab` component: artifact-colored stripe per card, chips (artifact / tool / EID / MITRE), timestamp, host/user
  - Per-row analyst note textarea (auto-persisted), tri-state status (Triage / Confirmé / Rapporté), unpin, "↗ Timeline" jump-back
  - Toolbar: pin counter (N/500), status filter chips, fuzzy search across description/source/tool/host/user/note, 3 sort modes, Markdown clipboard export, JSON export, "vider les preuves épinglées"
  - **Findings Board view** — new toggle (Liste / Board) beside the sort dropdown; kanban with 3 columns (Triage / Confirmé / Rapporté), native HTML5 drag-and-drop between columns updates status in-place, per-case view preference persisted via `heimdall.wb.view.<caseId>` localStorage key; compact cards show artifact chip, EID, MITRE, description (3-line clamp), host/user/timestamp, analyst note preview (2-line clamp), jump-back + unpin buttons
  - **Backend sync (multi-analyst)** — new `workbench_evidence_pins` table (v2.25 migration) with UUID pin_id, full forensic columns, `tags TEXT[]`, status, note, color; unique partial index `(case_id, collection_timeline_id)` prevents duplicate pinning server-side; new `/api/workbench-pins/:caseId` routes (GET list, POST create, PATCH update, DELETE single, DELETE clear); hybrid Zustand store — optimistic localStorage write then fire-and-forget REST sync; `hydrateFromServer(caseId)` called when the pinned-evidence tab mounts (server wins on reconnect); WebSocket broadcasts `workbench:pin:{added,updated,removed,cleared}` to `case:<id>` room for multi-analyst collaboration
  - **Tamper-evident chain-of-custody ledger** — new `workbench_evidence_audit` append-only table; every mutation (pin / unpin / update / clear) appends one row whose `content_hash = sha256(prev_hash || action || canonical_payload_json)` via a deterministic JSON encoder (keys sorted recursively), forming a verifiable hash chain per case; `GET /api/workbench-pins/:caseId/audit` returns the full ledger plus `{ verified: bool, broken_at: seq|null, count }` for defensibility in legal proceedings
  - **Ledger UI** — new `Ledger` view for pinned evidence (ShieldCheck icon); verification banner surfaces `Chaîne de preuve vérifiée` vs `CHAÎNE ALTÉRÉE` (with `broken_at` seq on rupture), operation count, distinct-analyst count, and SHA-256 chain-intact indicator; expandable per-entry rows show action-colored chip (pin/update/unpin/clear/import), actor name, UTC timestamp, truncated content hash, pin_id, prev_hash, content_hash, and a pretty-printed payload block; Refresh + Export JSON buttons for offline verification
  - **Live multi-analyst WebSocket sync** — `WorkbenchEvidenceTab` now subscribes to `workbench:pin:{added,updated,removed,cleared}` events on the shared `case:<id>` room (room membership already wired in `CaseDetailPage`); new `applyServer{Pin,Update,Remove,Clear}` store actions apply server-pushed changes **without** re-emitting REST sync, so concurrent analysts see each other's pins, status transitions, and unpins in real time with no echo loop
  - **Persistence Sweep analyzer** — new `Persistance` view (shield icon) runs 11 MITRE detection rules against pinned rows' description/source/tool/host blob: T1547.001 Registry Run Keys, T1547.009 LNK Startup, T1543.003 Windows Services, T1053.005 Scheduled Tasks, T1546.003 WMI Event Subscription, T1197 BITS Jobs, T1037.001 Logon Scripts, T1546.008 Accessibility Features (sethc/utilman/osk IFEO debuggers), T1546.015 COM Hijacking, T1574.011 Service Registry Perms, T1547.004 Winlogon Helper DLL; aggregates a weighted Persistence Score (low/medium/high/critical color bands), shows hits per MITRE technique with click-to-jump-back to Super Timeline
  - **Logon Session Reconstruction analyzer** — new `Sessions` view (logon icon) groups pinned `evtx/hayabusa` events with EID 4624/4625/4634/4647/4648 by extracted `TargetLogonId / LogonId` (regex against description), reconstructs sessions with start/end/duration, decodes LogonType (2=Interactive, 3=Network, 5=Service, 10=RDP…), extracts `Source Network Address` IP, classifies status (open / closed / failed / partial), renders one row per session with colored status stripe, inline event-chip strip (4624 green, 4625 red), jump-back to Super Timeline on chip click
  - **Pin → Rapport** — new "Rapport" toolbar button generates a printable forensic findings document (Blob URL, auto-invokes `window.print()`); respects current filters (status / search), fetches case metadata via `casesAPI.get()`, renders cover page (case number, title, investigator, description, generated-at UTC), summary counters, findings grouped by status (Rapporté → Confirmé → Triage) with accent-colored section headers; each finding includes artifact chip, tool, EID, MITRE, UTC timestamp, description, source, host/user context, analyst note (highlighted block), and a **chain-of-custody table** exposing `pin_id`, `pinned_at` UTC, `pinned_by`, `collection_timeline_id`, `dedupe_hash` for defensibility
- **EVTX per-EventID MITRE map** (`EVTX_MITRE_BY_EID` in `backend/src/routes/collection.js`) — 4624→T1078, 4625→T1110, 4688→T1059, 1102→T1070.001, 7045→T1543.003, 4698→T1053.005 applied for both `evtx` and `hayabusa` artifacts
- **Hayabusa forensic enrichment** — description regex extraction of ext/path/src_ip/dst_ip/details; INSERT extended from 20 to 25 columns so v2.23 unified fields populate at parse time
- **`hydrateTimelineRow`** — backend-side derivation of missing v2.23 columns (tool, event_id, ext, host_name, user_name, process_name, path, timestamp_kind) from `raw` JSON at GET time; applied to both Elasticsearch and Postgres response paths so legacy docs predating v2.23 no longer render blank TOOL/EID/EXT
- **`db/migrate_v2.24.sql`** — idempotent backfill for legacy rows (1679 tool/event_id rows + per-EventID MITRE for 6 event IDs)
- **Universal toolbar collapse** — `tl.toolbarCollapsed` localStorage flag now honored in all Super Timeline modes, freeing ~110-140 px of vertical table space
- **Architecture proposal** — `tasks/workbench_vs_timeline_architecture.md` documenting the analyst-review vs Timeline split (shell, Evidence Bridge, typography enforcement, build sequence)

### Changed
- **Super Timeline investigation tabs pruned** — reduced from 13 to 6 tabs (Timeline, MITRE, Persistance, IoA, Kill Chain, Export) to match real DFIR workflows; removed low-signal/overlapping views: Gantt, Heatmap, Dissimulation, Processus, Cluster, Multi-hôte, IA (IA remains accessible via the global Copilot modal `Ctrl+I`); command palette entries and tab-navigation hotkeys updated accordingly

### Fixed
- **EVTX / Hayabusa blank TOOL / EVENT ID / EXT** — Elasticsearch docs from v2.22 and earlier displayed empty unified columns despite the data being present in `raw`; resolved via the new `hydrateTimelineRow` path (no ES reindex required)
- **AppCompatCache path in Process column** — `ECS_COLUMNS.process` arrays cleared for `appcompat`, `mft`, `shellbags`, `registry`, `recycle`, `sqle` (no valid process concept for those artifacts)

### Dependencies
- **zustand ^4.5.0** added to `frontend/package.json` (Evidence Bridge store + persist middleware)

---

## [0.9.7] — 2026-04-14 — Security & Architecture Audit

### Security
- **XSS hardening** — `CaseDetailPage` print report and `BookmarkPanel` PDF export: added `esc()` helper escaping all 15+ adversary-controlled interpolations (`title`, `description`, `event_type`, `ioc_type`, `value`, `mitre_tactic`, CSS color attribute); eliminates MFT filename → stored XSS → analyst session hijack vector
- **Timestamp UTC enforcement** — all 30+ components previously calling `toLocaleString('fr-FR')` without timezone now route through `fmtLocal()` (UTC-forced, labelled); affected views: AdminPage, ThreatHuntPage, ThreatIntelPage, SuperTimelinePage, CaseDetailPage, ParserLogsPage, UsersPage, AttackChain, BookmarkPanel, CaseTimelineExplorer, SuperTimelineWorkbench, PlaybooksTab, LateralMovementGraph, SoarAlertsPanel, LateralMovementD3, AttackPathD3, NetworkGraphD3, AiCopilotModal
- **Print reports timezone** — case report and bookmark PDF timestamps now render as `YYYY-MM-DD HH:mm:ss UTC` instead of analyst browser local time

### Fixed
- **`normalizeTimestamp`** — offset-aware timestamps (e.g. `2023-01-15T14:30:00+02:00`) were silently discarded due to double-append of timezone suffix; now correctly converted to UTC ISO string
- **`useDateFormat` tzLabel** — default (non-UTC mode) was silent empty string; now shows `(local)` to prevent ambiguity between analysts in different timezones

### Performance / Memory
- **`parserWorker` backup** — replaced `spawnSync` with `spawn` pipeline (`pg_dump | gzip → file`); eliminates 512 MB heap ceiling that caused `ENOBUFS` on large forensic databases
- **CSV threshold** — `LARGE_CSV_THRESHOLD` lowered from 30 MB to 5 MB, reducing worst-case synchronous heap allocation from ~150 MB to ~25 MB

### Removed
- **`backend/src/routes/parsers.js`** — dead route never mounted in `server.js`; removed to eliminate accidental re-enable risk (full-file `readFileSync` OOM vector)

### Added
- **`fmtLocal(ts)`** utility in `utils/formatters.ts` — UTC-aware `toLocaleString` wrapper, shared across all non-super-timeline date displays
- **Admin → À propos** — new tab with collapsible credits table listing all integrated open-source DFIR tools (EZ Tools / MIT, Hayabusa / GPL 3.0, VolWeb / MIT, Volatility 3 / Volatility Software License)

---

## [0.9.6] — 2026-04-01 — Initial Public Release

### Added
- **VolWeb / RAM Analysis** — full stabilization of the upload pipeline (up to 256 GB)
  - Sparse pre-allocated file writes — no more corruption on network retry
  - Full async streaming to VolWeb via `createReadStream` + `FormData` (zero memory buffering)
  - Resume support: automatic detection of interrupted uploads, skips already-received chunks
  - Auto-provisioning: VolWeb superuser + MinIO bucket created on first start
  - Automatic VolWeb polling every 30s post-analysis with `volweb:completed` WebSocket notification
- **SOAR Engine** — automated parallel detection post-ingestion (YARA + Sigma + Threat Intel + Triage)
  - `automated_hunt_alerts` table with deduplication and per-alert acknowledgement
  - Auto-triggered after collection parse and BullMQ worker jobs
  - Real-time badge via WebSocket in case detail page
- **Collection Isolation** — each evidence collection fully isolated in Super Timeline
  - `evidence_id` column on `collection_timeline` (migration v2.18)
  - 3-layer IDOR protection: UUID validation → PostgreSQL ownership check → Elasticsearch term filter
- **Advanced Detections**
  - Timestomping: `$SIA` vs `$FN` comparison on MFT artifacts
  - Double extension: regex detection on MFT, LNK, Prefetch, Amcache
  - C2 Beaconing: coefficient of variation on connection intervals per destination IP
  - Persistence: 4 MITRE vectors (Registry Run Keys T1547.001, LNK Startup T1547.009, BITS Jobs T1197, Hayabusa Sigma)
- **Infrastructure & Admin**
  - Live Docker container dashboard: CPU%, RAM%, status (5s auto-refresh)
  - DoD 5220.22-M 7-pass hard delete (`shred -n 7 -z -u`) with Node.js fallback
  - DB backup trigger + direct download from admin UI
  - JWT rotation + Redis blacklist: 15min access token, revocable refresh token
- **Timeline UX**
  - Multi-select artifact type filter
  - Hayabusa row highlighting by severity (critical/high/medium/low)
  - Universal CSV export with configurable delimiter (`,` / `;` / Tab)
- **Enriched PDF Report** — Triage scores, YARA results, Threat Intel correlations, kill chain

### Fixed
- Frontend Dockerfile: replaced heredoc `<< 'SERVEREOF'` with `COPY server.js` for compatibility with non-BuildKit Docker builders

### Infrastructure
- Migrations: v2.18 (`evidence_id` on `collection_timeline`), v2.22 (`chunk_size`, `received_chunks_set` on `memory_uploads`)

---

## [0.9.5] — 2026-03-10

### Added
- **Conformité DoD** — Hard delete 7-pass with audit log (`wipe_standard: 'DoD 5220.22-M'`)
- **Docker Infrastructure Dashboard** — Dockerode integration, live container stats
- **JWT Rotation** — 15min access token + refresh token blacklist in Redis (migration v2.15)
- **DB Backup** — `pg_dump | gzip` via admin API, downloadable from UI
- **Audit Log** — extended to cover `logout`, `token_refresh`, `pcap_parse`, `backup_db`, `run_soar`

---

## [0.9.4] — 2026-03-07

### Added
- **SOAR Engine** (initial) — `automated_hunt_alerts` table, `soarService.ts`, fire-and-forget triggers
- **Phase 3 Threat Hunting** — persistence detector, multi-select type filter, Hayabusa severity highlighting
- **Bug Bash** — 5 fixes (file_size on import, React key prop, crypto require, socket catch, fmtSize TB)

---

## [0.9.3] — 2026-03-07

### Added
- **Playbooks DFIR** — 3 built-in playbooks (Ransomware 11 steps, RDP 10, Phishing 9), MITRE tags, per-step notes
- **Legal Hold** — HMAC-SHA256 signed manifest, admin-only toggle, UI banner
- **PCAP Parser** — tshark-based extraction (DNS, HTTP, TLS, TCP flows) into `collection_timeline`

---

## [0.9.2] — 2026-03-05

### Added
- **Chat live par cas** — Socket.io + DB persistence, floating panel, unread badge
- **Export CSV universel** — full-export from backend, configurable delimiter
- **Export STIX 2.1** — IOC bundle with STIX patterns, downloadable from case detail
- **Rapport PDF enrichi** — Triage scores §6, YARA §7, Threat Intel §8, Kill Chain §9

---

## [0.9.1] — 2026-03-01

### Added
- **Health Dashboard Admin** — PostgreSQL, Elasticsearch, Redis, ClamAV, BullMQ checks with LED indicators
- **Bookmarks + Attack Chain** — `timeline_bookmarks` table, BookmarkPanel, AttackChain kill chain (14 MITRE phases)
- **Lateral Movement Graph** — D3.js force-directed, Event IDs 4624/4648/4768/4769/4776/Sysmon 3
- **Triage Score** — 16 detection rules (EVTX + Sysmon), per-hostname risk score 0–100

---

## [0.9.0] — 2026-02-15

### Added
- Initial internal release
- Core DFIR platform: Cases, Evidence, Timeline, IOCs, Network, Reports
- Elasticsearch Super Timeline (index per case)
- BullMQ Worker architecture (parser isolation)
- ClamAV antivirus scan on upload
- VolWeb integration (Volatility 3 + MinIO)
- YARA + Sigma Threat Hunting
- TAXII/STIX Threat Intel connector with auto-correlation
- IOC enrichment (VirusTotal + AbuseIPDB)
- Sysmon open-source configs (SwiftOnSecurity, Neo23x0, olafhartong, ion-storm)
- Security audit: command injection fixes, secrets hardening, CORS, Docker USER, Nginx headers
