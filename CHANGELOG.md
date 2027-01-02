# Changelog — Heimdall DFIR

All notable changes to this project are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) — Semantic Versioning.

---

## [Unreleased]

### Added

- **Word export of a report** — a report can be exported as a `.docx` working copy, next to the PDF. Text, headings, lists, tables, images, footnotes, template fonts, margins, headers and footers are carried over; gauges and bar charts become tables. Pending suggestions are real tracked changes signed "Heimdall", and AI passages that nobody validated keep their mark. The file follows the same rules as a draft PDF: audience, TLP, pseudonyms, defanged indicators, annex confirmation, audit, fingerprint and hourly limit. It is never a final or interim report, cannot get a signed package and does not allow delivery: the PDF stays the reference document. Data tables stop at 5,000 rows and say how many are missing. Adds the `docx` 9.16.2 library and requires the `report_format.sql` migration before starting the new backend.
- **Signed report packages** — an approved final or interim PDF can be downloaded as a zip that a recipient checks without access to Heimdall. It holds the PDF, a manifest, the audit trail in JSON and CSV, a `SHA256SUMS` file, an Ed25519 signature, the public key and instructions in English for `sha256sum` and OpenSSL 3. The audit trail is complete for a full PDF; for one audience, or with names replaced, it only holds the entries about that PDF and says so. A package is frozen when it is prepared, so every later download gives the same bytes. Downloads are audited and count in the hourly export limit. The key comes from `REPORT_SIGNING_KEY`; Administration, Signing shows its fingerprint and the previous public keys. A report can now be marked as delivered only when a final PDF has a signed package made under the current approval. Requires the `report_packages.sql` migration before starting the new backend.
- **Interim reports and a "What changed" section** — an approved report can be exported as a numbered interim report, with the same review and checks as a final version. From the second one, the report opens with a section prepared without AI from the last interim report sent: changed conclusions, added sections, new confirmed IOCs and new recommendations, 40 lines at most in each group. The analyst reads it through and edits it before the review. A line taken from a restricted passage keeps its restriction, a confirmed IOC the report never cites is announced to the technical audience and in the full report only, and any final export is refused, with the line to fix, when the section repeats a restricted text, title or IOC without its restriction. Announced IOCs are recorded for each audience. An interim report keeps the same number for every audience, and never counts as the delivery of the final report. Requires the `report_interim.sql` migration before starting the new backend; editors opened before the update must be reloaded.
- **Pseudonyms in report PDFs**: each case has a table that groups the names, accounts, e-mail addresses and SIDs of a person under a stable label ("Utilisateur A"). An export can replace them in the text, the annexes, the links, the template texts, the file properties and the file name. It is on by default for the executive and technical audiences. A listed name left in the data stops the export, and a final version also asks to confirm the table and the images. Every opening of the table is audited without a name. Names inside images, typos, truncated names and names missing from the table are not replaced. Requires the `report_pseudonyms.sql` migration before starting the new backend; editors opened before the update must be reloaded.
- **Your own sections and framed blocks in reports**: an analyst can add up to 10 sections to a report, name them, move them and delete them, and can insert framed blocks with a title, one of 5 colors and free text. Templates can offer up to 10 sections to write, with an optional starter text, and up to 30 reusable blocks. Inserted blocks are copies, so changing a template never changes a report already written. Titles, order and frames are part of the fingerprint, the history and the comparison, and follow the audience restrictions. Approval is refused when an audience template titles a shared section differently from the report or the main template. With the built-in template, the PDF prints added sections after the built-in ones.
- **Rulers and page margins in the report editor** — the editor shows the page at its real width with a ruler above it and one on the side. Drag a margin, move it with the arrow keys (1 mm, 5 mm with Shift) or type it in Layout, Margins and rulers. Margins go up to 60 mm, with a minimum that keeps the header and footer clear, belong to the report and not to its template, are shared with co-authors, and apply to the full report and to the three audiences. The text always keeps at least 120 mm of width, or the template's width if it is narrower, and never covers the header or footer. Changing a margin returns an approved report to draft. Rulers are hidden when the whole page does not fit in the window; the panel stays available. Reports whose margins are unchanged keep the same version fingerprint. No migration.
- **One report, one export per audience** — sections and passages can be limited to the Executive, Technical or Legal audience, and passages can carry a TLP 2.0 level above the report's. An export or preview for an audience leaves out everything not meant for it: the filter runs on the server before anything is drawn, so removed text is absent from the PDF text, contents, bookmarks and metadata. Executive and Technical PDFs carry a fixed notice; Legal PDFs mark each removal and give the total. Before exporting, Heimdall lists what will be removed and asks for a confirmation when an IOC, evidence item or event cited only in removed text stays in the appendices, or when removed text still appears elsewhere. A TLP below the report's is refused, AI never writes in a PDF made for an audience, and each audience can have its own template per case. One approval covers the full report and the three audiences, and a final PDF must use the template approved for its audience. Restoring a version that lifts a restriction must be confirmed. Requires the `report_audiences.sql` migration; editors opened before the update must be reloaded.
- **Case items, analyses and @ mentions in reports** — the Insert menu and the / commands add blocks taken from the case: an IOC, a timeline event, an evidence item with its SHA-256, an ATT&CK technique or a frozen copy of a notebook entry. Each block keeps the value it had when it was inserted, with the date, and says when its source has changed since. Four analyses can be inserted the same way: a severity × impact matrix scored from 1 to 25, an ATT&CK matrix that separates techniques confirmed by an analyst from automatic detections, a chronology of flagged events and detection charts. Comments accept @ mentions of people who have access to the case; the person gets a notification that opens the report on the right thread. A partial index brings the ATT&CK count from 6.2 s to 49 ms on a case with 3 million timeline rows.
- **Full-page report editor** — Compose opens the report over the whole window, with the outline on the left, the page in the middle and the notebook, review, suggestions and comments on the right. Two tabs at the top switch between the report and the investigation without losing either. The toolbar no longer overlaps the side panel.
- **Four-eyes review of reports** — a report now moves through Draft, In review, Approved and Delivered, shown in a status bar above the editor. The author asks a named reviewer for a review; a person who has written in the report (typed, restored a version or ran an AI fill) cannot review it, admins and team leads included, and nobody can approve or deliver without the designated reviewer. During the review the reviewer can only suggest: typed text is underlined in violet under their name, deleted text stays struck through in grey, and the server refuses any other change from them, including restoring a version or an AI fill. The requester accepts or refuses each suggestion, one by one or all at once; accepted text becomes the requester's text, and every decision is kept in an append-only log. Comments can be attached to a passage, answered and resolved; a comment whose text was deleted keeps its original extract. Approval is refused while suggestions are pending or mandatory sections are empty, asks for confirmation when comments are still open, and freezes a version together with its template revision; any later change to the text or the template returns the report to draft. A final export is only possible from the approved version, without AI generation and with the approved template settings, and no role can force it; a draft PDF shows pending suggestions as in the editor. Every status change is audited in the same transaction. Requires a single backend process. Apply the migrations `report_revue.sql`, `report_suggestion_decisions.sql`, `report_commentaires.sql` and `report_commentaires_coherence.sql` before the server code.
- **Reports linked to evidence** — a passage can be linked to up to 5 sources (timeline events, evidence, IOCs) and gets a solid underline; a source that changed since the link shows a wavy underline and "à revérifier". The server checks that every link belongs to the case and refuses the others. The PDF prints "(pièce N)" with a footnote giving the file name, SHA-256 and date added to the case; numbers are fixed per case and never reused. The review flags times that differ from the linked event, times without timezone, mixed timezones, and host, account or file names absent from the case, with a close match to replace. A coverage list shows bookmarked events, IOCs marked malicious and evidence not cited; each can be inserted, linked or dismissed with a reason written to the audit. Before a final version, a dialog lists sources to recheck, findings without source, inconsistencies and uncovered items, and the analyst's confirmation is recorded in the audit with the version fingerprint; only unvalidated AI passages block. Reports without source links keep the same version fingerprint. Apply the migrations `report_pieces.sql` and `report_couverture_ecarts.sql` before the server code.
- **Per-occurrence exceptions to defanging** — the report editor underlines the indicators that will be defanged in the PDF (trust-listed ones excepted) and opens a card on click: defanged form, add to the case IOCs, or "Ne pas neutraliser..." with a mandatory reason to keep that one occurrence readable. The exception applies only while the text stays the same, never in code, at most 200 per report, and each one set or removed is written to the audit (author, section, reason, SHA-256 of the value) before the change is applied; without an audit row the change is refused. Reports without exceptions keep the same version fingerprint. No migration.
- **Indicators defanged in exported reports** — every IP address, domain, URL and e-mail address in an exported or previewed PDF is defanged by changing its last separator (185.220.101[.]47, hxxps://evil.example[.]com/a.php, alice@evil.example[.]org), in the text, notes, captions, tables, code blocks, IOC table, timeline, evidence fields, template texts and PDF metadata, and no link points to an indicator. Organisation domains and ranges can be kept readable through a platform trust list and a per-template list, edited by team leads and admins and audited; public suffixes such as co.uk or github.io are refused. CyberChef and mention cards use the same rule, and refanging an IPv6 address now gives it back intact. Creating or importing an IOC refuses a value that does not match its type. Stored reports and version fingerprints are unchanged. No migration.
- **Footnotes, numbered headings and a table of contents in reports** — footnotes are added with the Note button or /note and printed at the bottom of the page where they are called. A Layout menu, shared by co-authors, turns on a table of contents after the cover (page numbers matching the footer, clickable entries), a list of captioned figures and tables, and headings numbered 1, 1.1, 1.1.1 inside each section. Numbers are the same on screen and in the PDF, and previews follow the same settings. Turning on the table of contents or the list of figures roughly doubles the export time of the report it applies to; reports that use none of this keep the same version fingerprint and the same PDF. No migration.
- **Images in reports** — screenshots and figures can be pasted, dropped or added with the Image button (PNG, JPEG, and SVG converted to PNG in the browser), resized to 25, 50, 75 or 100 %, aligned and captioned. Images are stored per case in the database, keyed by their SHA-256, and cannot be changed or deleted except with their case. Metadata such as GPS position, camera, author names and colour profiles is removed before the fingerprint is computed. The server refuses an image that does not belong to the open case. In the PDF, captioned images are numbered Figure n across the report, each image carries the notice "analyst illustration, not evidence" with a short hash, and a missing image becomes a dashed placeholder. A PDF draws at most 100 images and 60 million pixels, and previews with images are limited to 60 per hour per user. Migration `report_images.sql`, to apply before the server code.
- **Report tables** — columns can be resized, cells filled with one of the twelve template palette colours, tables given a numbered caption and a header row, and tables now hold up to 20 columns instead of 8. The PDF follows the column widths and fills, prints Tableau n above a captioned table and repeats the header row on every page the table continues on. Reports that use none of it keep the same version fingerprint.
- **Text formatting in the report editor** — paragraphs and headings can be centred, right-aligned or justified, text can be set in superscript or subscript, highlighted with one of the twelve colours of the template palette, and a page break can be inserted. All of it is shared between co-authors, kept in the version history and printed the same way in the PDF. Reports that use none of it keep the same version fingerprint and the same PDF. No migration.
- **Uncertainty and consistency checks in report review** — the review now flags certainty words in paragraphs marked as hypotheses, and severities, counts or event dates that differ between sections. A final export lists the remaining remarks first, without blocking it.
- **File paths in report mentions** — typing @ in the Files filter now searches the file paths of the case timeline. Each case gets a path dictionary built in the background, so a search answers in about 100 ms on a case with 543,133 distinct paths. Path mentions are checked on the server like other mentions and printed as plain text in the PDF.
- **@ mentions in reports** — typing @ in the report editor lists hosts, accounts, IOCs and evidence from the open case; the chosen item is inserted with its exact name and stays linked to the case data. The server only searches the open case, refuses a mention that is not in it or whose name no longer matches, and refuses any change to an existing mention. When the item changes, is deleted or can no longer be found, the mention says so in the editor. In the PDF, mentions become plain text, IOCs are defanged (185.220.101[.]47, hxxps://) and a dated annex lists every mentioned item with its state. Reports without mentions keep the same version fingerprint and the same PDF. Mentions of file paths are left for a later change. No migration.
- **Review rules in the report editor** — a "Review" tab next to the notebook flags writing a reader cannot act on: vague dates, vague quantities, passive sentences with no actor, ambiguous wording, an executive summary over 150 words and acronyms never defined. The rules exist in French and in English (a per-report setting), run in the browser without AI or network calls, and underline the passage without changing the report content. A warning can be ignored for every co-author and brought back. On a test corpus of 205 sentences the rules raise no false positive and catch every faulty sentence, in both languages. Changing these settings does not appear in the report history and does not trigger an automatic version; restoring a version keeps the current review language. Migration `report_update_log_relecture.sql`, to apply before the server code.
- **Finding, interpretation and hypothesis labels on report paragraphs** — any paragraph can be marked as a finding, an interpretation or a hypothesis, with a low, medium or high confidence for the last two. The label sits in the margin of the editor and is set from the toolbar or with /constat, /interpretation and /hypothese. The PDF prints it in small type above the paragraph, sets hypotheses in italics and adds a legend at the end when at least one paragraph is marked. The version comparison shows a changed label, and a new review rule flags an interpretation that no finding in its section supports. Reports without labels keep the same version fingerprints and the same PDF.
- **Backup activation** — `start.sh` offers to enable backups at the end of the installation (not enabled by default). `bash backup.sh setup` does the same at any time: destination, password, time and retention, then repository initialization and daily scheduling. New commands `schedule HH:MM`, `unschedule` and `status`
- **Backup status shown** — backups are not enabled by default, and the platform says so: a banner for administrators on the dashboard and in Administration, a `backups` field in `/api/health` (`disabled`, `stale` or `ok`), a reminder at the end of `start.sh`, `start.ps1` and `update.sh`. The status is based on the last successful backup, not on a setting; the lateness threshold is set with `BACKUP_MAX_AGE_HOURS` (48 h by default)
- **"Backups" tutorial** in both READMEs
- **Common interface for AI providers (preparation)** — an `aiProviders` folder defines the interface of an AI provider, the Ollama connector (which delegates to the current router) and a registry. It is not wired in yet: the application keeps calling Ollama exactly as before. It prepares the addition of OpenAI-compatible servers, Claude and Gemini, configured by an administrator.
- **Administrator setup of AI providers** — the AI tab in Administration lets you declare providers (Ollama, OpenAI-compatible server, Claude, Gemini), enter an API key and enable them. Keys are encrypted in the database (AES-256-GCM, key `AI_SECRETS_KEY`) and are never sent back to the screen or written to logs. A provider is disabled by default; an external provider must use https; every case is confidential by default, including existing cases, and a confidential case can never use an external provider; to allow external use, confidentiality must be removed and then explicitly allowed, and a conflicting request is refused (setting reserved for administrators and team leads). Each creation, change and deletion is logged in the same transaction as the change: if the audit fails, nothing is changed. No external provider is wired in yet: only the configuration exists.
- **OpenAI-compatible AI connector and external access guard (preparation)** — a connector speaks the OpenAI format (LM Studio, vLLM, llama.cpp, local AI boxes, or an external provider) with streaming, tool calls and model listing. Redirects are refused, response size is capped, and the API key is masked in errors. For an external provider, a wrapper checks before each call that the provider is enabled and that the case allows it (never for a confidential case), writes an audit entry before sending (if it fails, nothing is sent), then an entry with the token count, never the content. A single entry point computes the provider class on the server side, and a test forbids bypassing the guard. The connector is not yet wired to the chat: no visible change.
- **Claude (Anthropic) and Gemini AI connectors (preparation)** — two connectors speak the Anthropic and Google APIs, with streaming, tool calls (responses not streamed) and model listing. They are always classed as external: an https address is required, they go through the access guard (never for a confidential case) and are audited before sending. The Gemini key goes in a header, never in the URL. No temperature parameter is sent to these two providers. Two optional settings: `AI_ANTHROPIC_VERSION` (default `2023-06-01`) and `AI_EXTERNAL_MAX_TOKENS` (default 4096). Tested against fake servers only, and not wired to the chat: no visible change.
- **Inbox and notifications with history** — a bell with a counter in the sidebar and an `/inbox` page (Unread, All, Archived) group each person's notifications, with read, archive, "mark all as read" and live updates. A notification linked to a case is only created for people who have access to that case, and each person only reads their own. Text is always displayed as text. Notifications that were read and archived more than 90 days ago can be purged (`INBOX_RETENTION_DAYS`, purge not scheduled for now). Older chat "pings" are still displayed. The service is ready, but no event (assignment, infected evidence, report ready) sends a notification yet: they will come with the next tickets.
- **AI provider chosen per case** — chat, agent mode and report drafts now use the provider configured for the case, instead of calling Ollama directly. Without a chosen provider nothing changes: the case stays on the local Ollama. A team lead or administrator sets confidentiality, external AI and the provider from the case's ··· menu ("Case AI"); choosing an external provider or allowing external AI asks for a confirmation that names the provider. An external provider is only accepted on a non-confidential case that allows it; making the case confidential or withdrawing the authorization detaches the external provider in the same transaction, with the before and after values in the audit. With an external provider, the model is the one configured by the administrator, never the one requested by the browser. Migration `case_ai_provider.sql` (column `cases.ai_provider_id`).
- **Warning on AI-written text** — an AI-generated report narrative is followed by a discreet note: the text was generated by an AI, may contain errors or hallucinations, and must be checked by the analyst. AI drafts also show it on screen. A narrative written by the analyst has no such note. When the AI is refused or fails during generation, the report is produced without a narrative and the analyst is warned.

- **Word-processor style report editor, multi-user** — the Writing tab replaces the seven plain text areas with a real shared editor, live: headings, bold, italic, underline, strikethrough, code, lists, task lists, quotes, code blocks, tables and links. A compact toolbar, a bubble on the selected text, the "/" menu and Markdown shortcuts (`##`, `-`, `1.`, `>`, ```` ``` ````, `[ ]`) save you from looking for tools; a table has its own toolbar when the cursor is in it. Each analyst sees their colleagues' named cursors and the section they are writing in. The report outline shows the state of each section (empty, word count, AI passages to check) and leads to the next empty section or the next AI passage. A notebook entry is inserted with "Insert into…" or by drag and drop, with its source. The PDF preview shows next to the editor without creating a report (it is written to the audit log), and the PDF keeps the formatting. Existing drafts are converted once, on first opening, without loss.
- **AI passages to validate** — text proposed by the AI stays underlined with a dotted line until an analyst has validated or removed it ("Undo" for 7 s). In the PDF, an unvalidated passage is printed in italics, followed by the note "AI-proposed passage, not validated by the analyst.", and the full warning with the model name is printed as long as at least one such passage remains.
- **Report history, versions and provenance** — every change to the report is written to an append-only log, in the same transaction as the save: neither the log nor the versions can be modified or deleted, except by purging a case. The History mode of the Writing tab groups the log (who wrote what, and when, plus the validated AI passages), the versions (manual, before restore, exported), the comparison of two versions, attribution by author, and the replay and verification of a version: fingerprint, log replay and anchoring in the audit. A restore creates a new version without deleting anything. Each PDF export freezes a version, and its SHA-256 fingerprint is checked again at download: an altered PDF is refused and the mismatch is audited. If the content has not changed since the last export, the existing version is reused. Migrations `report_history.sql`, `report_history_fixes.sql` and `report_history_limits.sql`.
- **History quota per case** — a case's history is capped at 200 MB (`REPORT_HISTORY_QUOTA_BYTES`, in bytes, at least 1 MB). The counter includes a fixed overhead per row. Editing is refused from 95% of the cap, with a clear message, and each refusal is audited; nothing is deleted. The official PDF export remains possible beyond the cap, and the overrun is noted in the audit. If changes could not be saved, the PDF is built from the last saved state and the analyst is warned. A restore or an AI fill refused by the quota is cancelled entirely. Exports and restores are limited to 20 per hour and per person, with the wait time shown.
- **Report templates with immutable revisions** — each change to a template creates a numbered revision that is never modified or deleted, with its fingerprint, and each creation, revision, archiving and change of default or case template is written to the audit. The built-in "Heimdall" template reproduces the historical rendering exactly. The template of an export is resolved on the server side (report, case, platform default, built-in template): an archived template can only be used by a team lead or an administrator, and the exported version records the revision used (`report_versions.template_revision_id`), as does the audit of each export (`report_export`, `generate_report`, `report_version_created`) in `template_revision_id`. An export version is only reused if the content and the template revision are identical: changing template creates a new version. Template writes are limited to 30 per hour and per person. Routes move from `/api/reports/templates` to a dedicated router.
- **Fonts and style of report templates in the PDF** — ten free fonts ship with the platform (Liberation Sans and Serif, Carlito, Caladea, Inter, Source Serif 4, IBM Plex Sans and Mono, Noto Sans, Merriweather), in roman, bold and italic, with their licences and SHA-256 fingerprints. A template that sets the fonts, the body text or the headings (size, line spacing, colour, weight) applies them to the text written by analysts in the PDF, including accents and characters outside Latin-1. The same calculation provides these settings to the editor (`GET /api/reports/templates/affaires/:caseId/style`) and serves the font files (`/api/reports/templates/polices`), so the editor wraps lines like the PDF does. The "Heimdall" template and templates without typographic settings keep exactly the current rendering. Margins, bands and the cover page come with the next step.
- **Report writing in the template's style** — when the case uses a template that sets the typography, the editor shows a blank page at the PDF's usable width, with the template's fonts, sizes, line spacing and colours. The editor bar shows the template and its revision. A dotted marker shows roughly where each 714 pt page of text ends; it stays approximate, because the PDF places the cover page and the tables before the sections. Text stays readable while fonts load. If they do not load, a warning says that line breaks may differ from the PDF. The "Heimdall" template keeps the current editor.
- **Report template identity in the PDF** — a template now sets the page format and margins, a cover page, header and footer bands (colour or image background, text with dynamic fields such as case number, version, date, author and diffusion, "Page X/Y"), logos and a watermark. Logos are PNG or JPEG only, fully checked on upload (2 MB each, 32 logos and 10 MB per template), stored once per template and never modified; a logo cited by a template revision, a draft or an export cannot be deleted, which the database enforces. Each image is checked and embedded once per PDF, a template cannot list the same logo twice, and a document draws at most 64 images. The "Heimdall" template keeps exactly the historical rendering. Migrations `report_templates_identite.sql` and `report_template_asset_guard_fonds.sql`.
- **Visual template editor** — team leads and administrators edit a template like a word processor: Structure, Style, Bands, Cover page and Watermark tabs, a page they edit in place, and a status bar with the change log. A template can be duplicated, with its logos, and the copy records which revision it came from. A PDF preview renders the unsaved template on fictitious data, marked "APERÇU" on every page whatever the template's watermark; it stores nothing, is written to the audit log and is limited to one at a time per person and 20 per hour.
- **Templates edited by several people at once** — several team leads can edit the same template live, with each person's cursor and no conflict screen. "Save" freezes the shared state as a new revision, and the audit lists every contributor and what they changed; saving waits until the server has confirmed the last change. A revision saved from an outdated base is refused. Analysts, built-in templates and archived templates have no live session. Migration `report_template_drafts.sql`.
- **Template sections in the report** — the report's editor and outline follow the order and titles of the case's template. Fixed texts written in the template are shown read only, and mandatory sections are marked. Sections the template does not use stay editable under "Other sections", so no text is lost when the template changes. The AI draft follows the template's outline. Team leads and administrators choose the template of a case's report from the editor; the choice is audited.
- **Draft or final export** — a PDF export is either a draft, with a watermark on every page (built-in template included), or a final version. A final version is refused while an AI passage is not validated or a mandatory section is empty; an administrator can export it anyway, and the audit then records which sections were empty. Every refusal is audited. The diffusion is recorded in the exported version and in the audit, an export version is only reused for the same diffusion, and the date printed in the PDF is the version's creation date, in UTC, so re-exporting a version gives the same date.
- **Template import from a Word document** — team leads and administrators can create a template from a `.docx`. The import takes the fonts (mapped to the bundled catalogue), the Normal and Heading 1 to 3 styles, the page size and margins, and the header and footer with their images; page number, page count and date become dynamic fields. The document body is never imported. A report lists what was not taken, and the new template opens in the editor with the imported content not yet saved: "Save" creates its first real revision. Files are limited to 50 MB, 2,000 entries and 100 MB decompressed, counted while reading; documents with macros, a DTD or XML entities, paths leaving the archive or encrypted entries are refused, and external links are never followed. At most two imports run at once, and XML parts other than the document body are limited to 2 MB. Each import and each refusal is audited with the file's SHA-256 fingerprint and size, never its content, with at most 60 audited refusals per hour and per person; the audit also records the categories of what was not imported, and the first save of an imported template and any copy of it keep a link to the source file. Embedded objects (OLE, ActiveX) are never read and are listed in the report. `fast-xml-parser` becomes a direct backend dependency.
- **Template sharing and examples** — a template can be exported as a `.heimdall-template.zip` archive (the template and its logos) and imported on another instance. The import applies the same limits as a Word document, accepts only the template file and its PNG or JPEG images, recomputes each image's SHA-256 fingerprint, and requires every logo the template cites; exports, imports and refusals are audited. "Start from an example" offers three templates shipped with the platform (incident report, expert report, executive summary); choosing one creates an editable copy, and nothing is created until someone asks. A user can export at most 60 templates per hour; a damaged archive is refused with a clear message, and an example file that fails to load is skipped with a warning instead of hiding the others.

### Changed

- **Amethyst accent** — the accent colour moves from a very saturated bluish violet (`#8b7fff`) to a more restrained amethyst violet: `#a08fd6` on the dark theme, `#6f5ab3` on the light theme. The old light-theme accent only reached a contrast of 4.3 on the background; the new one reaches at least 4.5 on all surfaces, in both themes. Text on a solid button uses a new dedicated colour, `--fl-on-accent`: dark on amethyst, white on the light theme's violet. Before, it was white everywhere, which was hard to read on the dark theme. The network map colours do not change.
- **Local database copy** — the "Backups" tab in Administration becomes "Local copy": it copies the database only, on the same machine, and states clearly that this is not a backup
- **AI chat on a host without GPU** — the "no token received" (`AI_STREAM_IDLE_MS`) and generation (`AI_GEN_TIMEOUT_MS`) timeouts go from 2 and 3 minutes to 10 minutes: a CPU-only machine can take several minutes to produce the first token. The model is still chosen automatically among those installed; `.env.example` now suggests `qwen2.5:3b`, which is faster on CPU.
- **Browser console** — opening a case no longer writes debug messages to the console. One of them displayed the full case object. The error message shown when loading fails is kept.
- **Adjustable AI model context window and memory retention** — the backend sends `AI_NUM_CTX` (8192 by default) and `AI_KEEP_ALIVE` (30 minutes) to Ollama for chat, reports and agent mode. Without them, Ollama used 4096 tokens on CPU only and cut the middle of a longer prompt, without any error: an instruction placed at the start could be lost. The model stays loaded for 30 minutes instead of 5, and the memory cache grows by about 0.3 GB for the 3B. The prompt and response token counts are logged (never the content), with a warning when the prompt reaches the window. A missing or invalid value leaves Ollama's behaviour unchanged.
- **AI chat prompt reordered to reuse Ollama's cache** — instructions, the case and the investigation context come first, then alerts, IOCs, artifacts, exhibits and notes, and last the items relevant to the question. The counters have left the section titles and each sort has a unique key, so the start of the prompt stays identical from one question to the next. Measured on the 3B, CPU only, about 1 450 tokens: the second question goes from 101 s to 12 s.
- **Auto-triage always local** — auto-triage run after a parse never sends data to an external provider, even if the case allows it: only an analyst's actions can do that. It is skipped for a case linked to an external provider.
- **AI errors explained** — the three chat windows show a clear message when external AI is refused for the case, when the provider returns an error or when the service is unavailable, and the stream stops at the first error.

- **Report real-time channel hardened** — the server checks the analyst's access to the case on each send and cuts editing as soon as access is lost. Each change is checked before being applied: only editor elements, styles and attributes pass, with limited nesting depth. Throughput (30 changes and 2 MB per second), report size (10 MB) and PDF length (200 pages of written text) are capped, and only one preview at a time is allowed per person. A malformed message no longer crashes the server, and a cursor forged by a colleague no longer blocks the other editors. When a change is refused for exceeding the rate limit, the browser resyncs and resends it; a refusal for content or size switches the editor to read-only with a clear message.
- **Reports and fonts hardened** — in the written text of a styled PDF, characters that reverse the writing direction or stay invisible appear as `[U+202E]`: direction overrides (U+202A to U+202E, U+2066 to U+2069), invisible spaces and separators, Hangul and Khmer fillers, and tag characters U+E0000 to U+E007F, which can hide an entire text. Ordinary direction marks (U+200E, U+200F, U+061C), joiners (U+200C, U+200D) and emoji variation selectors stay as they are. A deceptive file name such as `facture_[U+202E]txt.exe` remains readable as typed. At render time, each style value is checked a second time: a colour, size or font out of bounds, coming from an old revision or a modified database, falls back to its default value in the PDF as in the editor. Fonts are only served and embedded in the PDF if their content matches the fingerprint in `SHA256SUMS`. Their address carries that fingerprint (`?v=`), which lets the browser cache them without the risk of serving a stale file.
- **Content security policy without Google Fonts** — `fonts.googleapis.com` and `fonts.gstatic.com` are removed from `style-src` and `font-src`: the interface no longer loads anything from Google now that fonts are self-hosted. The change takes effect when Traefik restarts.
- **Content security policy** — Traefik allows `frame-src 'self' blob:` to show the embedded PDF preview; only files created by the page itself can be displayed there.
- **Report templates reserved for team leads and administrators** — creating, editing, archiving or deleting a template requires the team lead or administrator role; an analyst can still choose one, but no longer sees these commands. Deleting a template now archives it (its revisions and past exports stay readable). An author without this role can no longer edit their own template.
- **Migrations without a date prefix** — migration files lose their `YYYYMMDDHHMMSS_` prefix (`case_ai_provider.sql` instead of `20261209120000_case_ai_provider.sql`); their content is unchanged and their order comes only from `db/migrations.manifest`. `db/migrate.sh` and `start.ps1` first rename the names already recorded in `schema_migrations`, so an installed database replays nothing, and both refuse a migration file that still carries a date prefix. The 0.10.0 notes below keep the names those files had when that version shipped.
- **Links in reports** — a new link must start with `https://` or open a case page in Heimdall (`/cases/...`); `http://` addresses and other internal paths are refused in the link dialog and stay plain text in pasted, imported or AI text. Links already written are kept, so drafts and archived versions do not change.
- **Report export code** — the export route (1,157 lines) is split into six services, the rich text module (842 lines) into four files, and the section editor (838 lines) hands two parts over to hooks. Exports made from the editor give the same result.

### Removed

- **Reports from text sent straight to the API** — `POST /api/reports/:caseId/generate` now requires `use_draft: true` and answers 400 `draft_required` otherwise. The old call produced a PDF with no saved version, audience or approval; the interface had stopped using it. The rendering code it needed is gone.

### Fixed

- **Report edits resent after a disconnection** — changing the same setting twice while offline, such as the alignment of a paragraph, made the server refuse everything sent on reconnection, and the editor switched to read-only. Each value is now checked and the edits are accepted.
- **Headings in the report editor** — with a template that sets no style of its own, such as the built-in one, headings inside a section looked like plain text. They now use the sizes printed in the PDF: 13, 11.5 and 10 points, in bold, over 9.5-point text.
- **Template editor crash when typing a section title**: typing in the title or fixed text of a section, in the Structure tab, no longer breaks the page.
- **Template edits resent after a rate limit**: when several people can edit a template, changes made during a rate limit or a reconnection were refused if the same field had changed more than once, and the editor closed the session. They are now accepted, and every value is still checked.
- **Long indicators printed in full in report PDFs**: the indicator table cut any value after 59 characters, so a SHA-256 lost its last 5. A SHA-256 now fits on one line at the default margins, and longer values wrap.
- **Report PDFs follow the margins of their template** — the text written in the editor kept the default width in the PDF, whatever margins the template set. It now stays inside them, so the next PDF of a report whose template has its own margins may be laid out differently.
- **Text no longer lost when typing fast in the report editor** — the server checked several edits of one report at the same time, so in an empty section the letters could be checked before their paragraph existed, and the editor switched to read-only. Edits of one report, and of one report template, are now handled one at a time in the order they arrive. After a rate limit or a reconnection, the editor resends what is missing instead of closing.
- **Report PDFs destroyed with their case** — permanently deleting a case removed the evidence and the database rows but left the exported report PDFs in the upload folder. They are now wiped through the same journaled procedure, including PDFs left by an interrupted export, and the audit entry gives their number. PDFs left by cases deleted before this version are not cleaned up.
- **Signing in from a second tab no longer signs out every tab** — the first tab, whose session had been closed, cleared the tokens shared by all tabs within a minute. It now picks up the new session, or goes back to the home page if another account signed in.
- **Report sections made only of images or blocks** — a section without any typed text was treated as empty: it was left out of the PDF when no other section had text, AI text could be generated in its place, and a mandatory section blocked the final version. It now counts as written, and the outline shows how many blocks it holds.
- **Commenting no longer overwrites the passage** — after clicking Comment, the cursor stayed in the report and typing replaced the selected text. It now moves to the comment field.
- **Report text readable on the white page** — with a template that has no saved style, the report page turned white but kept the light grey text of the dark theme, so text and dialogs on the page were barely readable. The page now falls back to the PDF's dark ink and violet accent.
- **Translation check** — `npm run i18n:check` now reads the same files as the application, including `inbox.fr.json` and `inbox.en.json`. It wrongly reported 22 inbox keys as missing, although they were displayed correctly.
- **Super Timeline: a failed search is no longer shown as empty** — when loading fails, the timeline shows "The search did not complete" and offers "Retry", keeping the filters. Before, it showed "no events". A truly empty result now lists all active filters, including those without a chip: detections only, kind, artifact name, hunt, result, evidence, vendor, SHA-1. The filter counter in the status bar follows the same list.
- **Super Timeline: CSV export matches the screen** — the export sends the same filters as the grid: vendor, SHA-1, severity, artifact name, kind, evidence, result, hunt, column operators, multi-sort. It also shows when it is running and reports its failure. The server does not yet apply the kind or the sort to the export.
- **Super Timeline: first click on an artifact type** — when no type is selected, the click selects that single type. Before, it excluded it.
- **Super Timeline: failures reported** — sending to the notebook, notes, tags and saved searches now report their failure. A note that could not be saved keeps the typed text. Renaming and deleting a saved search are done in the page, without a browser dialog.
- **Super Timeline: accurate help** — the help no longer announces the `E` and `← →` shortcuts, which did not exist. It documents `d`, Ctrl+click, Shift+click and drag and drop to group. Labels for the help, filters, grouping, notes and searches are translated into French and English.
- **Ghost sources in the report PDF** — a case link written in a code block, or typed as plain text, was counted as a source: the appendix listed a source cited nowhere and the numbers in the text were shifted. Only real links count now.
- **Local database copy** — the `/app/backups` folder belonged to root while the backend runs as `node`: the copy could not be written
- **AI settings ignored** — `docker-compose.yml` only passed `OLLAMA_URL` to the backend: the `AI_MODEL`, `AI_MAX_HISTORY_MESSAGES` and `AI_TEMPERATURE` variables and the timeouts from `.env` had no effect. They are now passed. On a slow host, the AI chat was cut off after 2 minutes without a response and the interface stayed in a loading state.
- **`/no_think` directive limited to the Qwen 3 family** — the AI chat added the `/no_think` line at the top of the system prompt of every model, although this directive only works with Qwen 3. For `qwen2.5` or `llama`, it was just stray text: one chat reply even returned that line. It is now only added to models whose name starts with `qwen3`. Behaviour does not change for Qwen 3.
- **AI chat suggested questions menu** — the book-icon button did not close the menu when clicked: the click closed the menu, then reopened it straight away. The same button now closes it. Other behaviour is unchanged: a click elsewhere on the page closes the menu, and a click inside the panel leaves it open.
- **AI chat history** — the AI received the 10 oldest messages of the case instead of the 10 most recent, and the history screen showed the 30 oldest: after a few exchanges, the end of the conversation was missing. The most recent ones are now kept and rendered in chronological order.

### Security

- **Forged edits in shared report and template editing** — the server looked up the parent of an edited item in the received update before the stored document, while the document always wins when the update is applied. A user allowed to edit a report could therefore send a forged update whose content skipped the allow-list, the check that images, mentions and blocks belong to the case, and the audit. The check now follows the exact order in which an update is applied, and refuses updates that are inconsistent, incomplete or empty in places, delete content that does not exist yet, or could make the document impossible to save. Report templates had the same flaw.
- **Development tools up to date** — `vite` moves to 6, `vitest` to 3, and `handlebars`, `brace-expansion`, `browserslist`, `postcss` and `source-map-js` are refreshed in the lock files. These packages are not shipped in the application. Frontend Dependabot alerts: 13 → 6, none high left. Backend: 17 → 13, none critical left. Two critical alerts remain on `vitest` and `tinypool`: their fix requires `vitest` 5, a major version not yet decided.
- **Logging and query parsing up to date** — `morgan` moves to 1.12.1: a quote or line separator slipped into a field supplied by the client, such as the user-agent, can no longer distort a log line. `qs` moves to 6.17.1, forced by an `overrides` because Express required the 6.15 series. Backend `npm audit`: 13 → 11 alerts, `qs` and `morgan` no longer listed.
- **Protobuf and XML parsing up to date** — `protobufjs` moves to 7.6.6 and `fast-xml-parser` to 5.12.1, used by the `minio` client to read S3 responses. Two transitive packages are added (`anynum`, `is-unsafe`). Backend `npm audit`: 11 → 9 alerts.
- **Interface router up to date** — `react-router-dom` moves to 6.30.6, which fixes an open redirect that could lead to XSS. `react-router` and `@remix-run/router` are upgraded with it. Two alerts on `react-router` remain open: their fix requires version 7, not yet decided.
- **Evidence CSV parsing: `csv-parse` 7** — the package moves from 5.6.0 to 7.0.3, which fixes a prototype replacement through column names (the current code did not use the affected options). CSVs are read identically, except in two cases: a column named `__proto__` is now kept as an ordinary field instead of being dropped, and a BOM at the start of a file no longer ends up in the first column name when `trim` is active (network connections list). Reading is a little slower (about 10 to 40% on 300 000 lines). Backend `npm audit`: 9 → 8 alerts.
- **`uuid` up to date** — `uuid` moves from 9 to 11.1.1, which fixes a missing bounds check in versions 3, 5 and 6 when a buffer is provided. The code only calls version 4 without an argument, so the flaw was not reached. The nested copy of `dockerode` is aligned on the same version by an `overrides`. Backend `npm audit`: 8 → 6 alerts.
- **Ollama address checked at startup** — the backend refuses to start if `OLLAMA_URL` does not point to the private network (loopback, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, `host.docker.internal` or a service name without a dot) or does not use `http:`. `AI_ALLOW_EXTERNAL_OLLAMA=true` explicitly lifts the block. It is a configuration safeguard: it does not resolve DNS names and does not replace a network rule.
- **Clearing of AI history and context is logged** — clearing a case's AI history or investigation context now writes an entry to the audit log (`ai_history_cleared` or `ai_context_cleared`, with the case, the author and the number of rows, never the content). Automatic triage also filters its event reads by case, in addition to `result_id`.
- **Development tools up to date (CSS parsing, file watching)** — `postcss-selector-parser` moves to 6.1.6 on the interface side (fixes a quadratic complexity and an unbounded recursion) and `minimatch` to 11.0.9 under `nodemon` on the server side (fixes a denial of service by amplification). These are development tools, absent from the production image. One transitive package is added on the server side, `@isaacs/nonrecursive-glob-match`, and `minimatch` 11 requires Node 20 or 22 or later. Backend `npm audit`: 6 → 4 alerts.
- **Test tools up to date (vitest 4)** — `vitest` moves to 4.1.12 on the interface side, which removes `tinypool` (two critical alerts: prototype pollution leading to code execution in worker options), `@vitest/mocker` (arbitrary file read, code injection) and the flaw in `vitest` itself. These are development tools, absent from the production image. Two small packages are added (`obug`, `@standard-schema/spec`, MIT licence, no dependencies) and ten are removed. Test suite unchanged: 1 948 tests pass.
- **Interface router and translations up to date (react-router 7, i18next 26)** — `react-router-dom` moves from 6.30.6 to 7.18.7 (fixes an open redirect through a backslash in `Link` and `useNavigate`, and a constructor injection when deserializing errors), `i18next` from 23 to 26 and `react-i18next` from 14 to 17 (fixes a recursion on native objects in `deepExtend`). The application only uses the declarative router (`BrowserRouter`, `Routes`, `Navigate`) and static translations: no code change was needed. Two runtime packages are added (`cookie`, `set-cookie-parser`, MIT licence) and two are removed. Interface `npm audit`: 0 alerts. 1 948 tests, build, design checks and loading in a browser verified.
- **Secure AI model download and hardware-based catalogue (server)** — the model download route no longer accepts any name: only names from Ollama's official library pass, and an external registry name is refused unless explicitly enabled (`AI_ALLOW_CUSTOM_REGISTRY=true`). Each model download and deletion is audited before it acts (if the audit fails, nothing is done), only one download runs at a time, and a disk that is too full or a model too large for the memory is refused with a clear message (exceeding memory can be confirmed). New administrator routes: `/api/llm/hardware` (memory, cores, GPU, free disk, Ollama version, loaded models) and `/api/llm/catalog` (22 models with size, context, capabilities, licence and fit for the machine). Optional settings: `AI_HOST_RAM_GB`, `AI_HOST_VRAM_GB`, `AI_HOST_DISK_FREE_GB`. Licences are only marked as verified when they have been read on the model's page. The interface is not wired in yet.
- **AI provider guard hardened** — before each external call, the guard re-reads the case and its linked provider in one query: a disabled or detached provider, or a case that has become confidential, is refused even for a request already in progress (for example the second call of agent mode). A provider resolved for one case cannot serve any other. Error messages returned to the browser come from a closed list, without provider details, internal addresses or raw messages, including on `/api/llm/analyze` and the chat history. An agent-mode tool error is no longer copied into the prompt. A chat message longer than 8 000 characters is refused.
- **Public Ollama treated as external** — if `OLLAMA_URL` points to a public host (`AI_ALLOW_EXTERNAL_OLLAMA=true`), Ollama is guarded and audited as an external provider: a confidential case or a case without authorization is refused, and `/api/llm/analyze` is refused. Before, this data was sent in clear text without any control or audit.

## [0.10.0] — 2026-11-21

First numbered version since 0.9.11. It groups everything delivered from 14 August to 21 November 2026. The version is now unique: the `VERSION` file is the reference for the backend, the frontend, the health API, the installer and the READMEs.

### Added

- **Single application version** — `VERSION` at the root, set by `bash version.sh set X.Y.Z` and checked by `bash version.sh check`: package.json, README, changelog entry and Git tag if any. `update.sh` stops before any change if the version is inconsistent
- **Update without data loss** — `update.sh` (and `update.ps1`) checks the environment, builds while the old version is still running, verifies the audit chain, backs up and checks the database before the migrations, then records the update in the audit log with an anchor to verify the next time
- **restic backup tool** — `backup.sh` backs up the database and the evidence volumes, verifies and restores them without ever touching the production volumes
- **Evidence integrity checks** — a check can be started from a case or an evidence item, shows its progress in real time and is recorded in the audit chain; a nightly check is available (disabled by default)
- **Storage inventory** — `backend/scripts/storageInventory.js` matches the files on disk against the evidence records in the database and reports orphans, including in `/app/temp`
- **Temporary file purge** — destroying a case also erases, in 8 passes, its parsing outputs, its Hayabusa results and its memory uploads left in `/app/temp`. A sweep runs at startup and then every 6 hours, and records each removal in the audit log before and after the erasure
- **Schema parity check** — at each update, the database columns are compared with those of a fresh installation (`db/schema.columns`), and any missing column is reported
- **Writing from the notebook** — the writing screen places the notebook next to the report sections; the AI draft relies on the notebook; the PDF carries a "Sources" appendix checked against the database
- **Hunt verdicts** — a verdict is set on the (case, rule) pair, pins the rule's fingerprint and becomes stale if that fingerprint changes; hunt hits are stored persistently on the timeline rows
- **More robust import** — the import chain survives a page reload, several evidence items are sent together, the import panel shows the real server logs, and a parse interrupted by a restart resumes
- **Original archives kept** — the archive of an imported collection is kept so that its fingerprint remains verifiable

### Changed

- **Users retired instead of deleted** — deleting an account retires it permanently: sessions and tokens revoked, password unusable, profile anonymised, old name released. The audit and the investigation work remain attributed to the account; names starting with `deleted-` are reserved
- **SQL migrations are the only source of the schema** — the backend no longer creates any table or column at startup; `bash db/migrate.sh` is required at each update, which `update.sh` does
- **Backend image** — Debian 13, without npm, each tool pinned and checked by fingerprint at build time; a failed download makes the build fail
- **Zimmerman tools** — moved to .NET 10, then to version 2026.11 after comparing their output on public samples (identical output, plus one `ResidentDataDecoded` column for MFTECmd and two EvtxECmd maps); the tools volume is resynchronised at startup and the previous set is kept
- **Sigma-to-SQL compiler** — the condition grammar is parsed instead of matched by pattern; no rule compiles to `TRUE` any more; an unreadable rule is refused, never executed; the MITRE attribution comes from the rule's YAML
- **Network map** — link registry, zone columns inferred and declared, unified header; case mode is still limited to one collection
- **Super Timeline** — server-side sorting covers the 13 grid columns, the "deduplicate" toggle is removed, and a facet truncation is visible on screen
- **Ingestion** — a CSV ingestion keeps all columns; an artifact sub-family becomes a full type; the deduplication fingerprint identifies a row by its content (except EVTX and MFT), which recovers about 9 300 events that were previously lost on a reference case
- **Collection tabs** — tabs that do not fit move into a "More" menu
- **CyberChef translated** — the page is displayed in French and English
- **README** — links to the local documentation are removed; tests and CI remain on the maintainers' machines

### Security

- **Per-case access on every identifier** — evidence, parsing, uploads, lists, triage, timeline, VolWeb and chat check access to the case of the targeted object, for both reads and writes
- **Sessions** — revalidated on each request, revocation persisted in the database even during a Redis outage, revoked users disconnected in real time
- **Audit chain** — tamper-proof end to end, with a dedicated key (`AUDIT_HMAC_KEY`) and its rotation; critical actions are audited within their transaction
- **Exports** — the anonymised export no longer contains a re-identification table; formulas are neutralised in CSV exports
- **Hardening** — uploads bound to their owner and case, investigator change reserved to admin and team_lead, static server confined to its directory, AI chat and VolWeb links filtered, notebook Markdown escaped, reads and searches of collection files audited
- **Containers and dependencies** — images pinned by digest, MinIO limited to the local host, vulnerable dependencies updated
- **Erasure** — destroying a case erases all of its storage; a sparse file is only rewritten on the blocks actually written

### Fixed

- **IOC enrichment columns** — missing on existing installations despite their migration; they are restored, which repairs the legal hold manifest export and IOC enrichment
- **IOC confirmation** — it always failed, due to a missing `notes` column
- **User deletion** — it failed as soon as the account had been used
- **Dashboard and triage** — a failing query returned zeros without reporting anything; it now returns a logged error
- **PDF report** — it claimed "Integrity verified" without checking anything; it now shows the latest real check of each evidence item
- **YARA scans** — a scan that read no file is no longer presented as "clean"; 65 rules that did not compile are disabled and the dependent rules repaired
- **Parsers** — a parser that exits with 0 without writing a CSV is a failure; a CatScale parse without a linked evidence item is refused; the amcache source is filled in
- **Elasticsearch** — PIT pagination and streamed CSV export no longer read an incomplete index
- **Parsing staging** — two files with the same name no longer overwrite each other
- **CyberChef results** — operations on raw bytes (NTLM, hashing of decoded data, decodings) produced wrong results without any error

### Migrations

The application version and the schema evolve separately: these migrations are applied with `bash db/migrate.sh` (run by `update.sh`), in the order of `db/migrations.manifest`.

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

- **Evidence-centred ingestion pipeline** — archives and directory trees are now walked, classified and tracked file by file. Deduplication takes into account the evidence, the hash, the parser and its version; the state stays explicit until `evidence:ready` is emitted
- **Automatic threat hunting after ingestion** — a ready evidence item can trigger the full hunt in the background via BullMQ. Runs are persisted in `hunt_runs`, protected against duplicates per case and remain viewable after a restart
- **Materialisation in the Super Timeline** — parser results are injected into `collection_timeline`, which makes the ingested events visible in the timeline and actually usable by the SQL detectors
- **Mixed raw + CSV collections supported** — native artifacts are parsed first, then CSVs only fill in the types that produced no result. Mappings are derived from the artifact registry, with deduplication based on the timestamp column actually resolved
- **Usable parsing log** — the logs page exposes the CSV import decisions and the exact reasons for skipped files, and lets you export the execution log
- **Platform detection** — the platform of an imported collection is detected and persisted so that the matching parsers, rules and views can be applied
- **CatScale Linux coverage** — important forensic fields are promoted to structured columns, time anchoring has been made reliable, and five Linux detection packs cover access, credential access, evasion, execution and persistence

### Added (Investigation & Collaboration)

- **Investigation kanban** — investigation steps can be organised by status (`todo`, `doing`, `done`, `blocked`) with drag and drop, optimistic updates and synchronisation with the existing workflow tracking
- **Complete DFIQ catalogue** — DFIQ scenarios, facets, questions and approaches are available in the investigation space, with creation of custom questions and linking to the case's evidence
- **Real-time collaborative reports** — drafts use Yjs, are persisted on the server and resynchronise after a reconnection, allowing simultaneous editing without overwrites
- **Richer Super Timeline** — adds saved searches, a context view around an event, and a comparison between two timelines per evidence item or per host
- **Investigation actions from the network map** — a network artifact can open its event in the timeline, become an IOC or be pinned as a finding without leaving the analysis flow
- **Real time per case** — evidence, parsing, timeline, report and network events use consistent Socket.IO rooms, filtered according to access rights to the case

### Changed (Threat Hunting & Interface)

- **Full Threat Hunting redesign** — the six tabs were rebuilt on a common visual language, with more readable Sigma and YARA tables, consistent states and filters that are easier to understand
- **Richer Sigma context** — rule metadata is persisted and can be back-filled; the sample size of a hunt is kept so the results are read correctly
- **Unified design system** — local adoption of the IBM Plex families, new `DataTable` and `ScopeBar` components, harmonised global styles and automatic checks of visual and i18n consistency
- **Documentation reworked** — README, roadmap, security guide and French/English tutorials were aligned with the current workflows and features

### Added (Lateral Movement)

- **Lateral movement derived from the network** — the "Lateral Movement" view now builds edges from `network_connections` (PCAP / CSV imports), and no longer only from Windows EVTX logon events. Internal↔internal connections on lateral protocols (SMB 445, NetBIOS 139, WMI/RPC 135, RDP 3389, WinRM 5985/5986, SSH 22, VNC 5900) are injected into the lateral graph, so that a case fed only by a PCAP shows the pivoting instead of an empty view (`backend/src/services/lateralMovementService.ts`, `backend/src/routes/cases.js`)
- **Edge origin** — each lateral edge carries an `origin` (`evtx` / `network` / `both`); network edges are shown as dashed lines with a colour per protocol and a dedicated legend entry (`frontend/src/components/network/LateralMovementD3.jsx`)
- **Network score factors** — a node reached via RDP/SSH/VNC gains a "Remote network access" factor (+10); a node that only has network evidence is marked "Network evidence only (not confirmed by auth)"

### Security

- **Consistent RBAC on cases** — REST routes and Socket.IO handlers tied to a case now systematically check that the user can access it, including for chat, reports, parsing and the network map
- **Uploaded file confinement** — names coming from uploads are normalised before any path is built, to block directory traversal on the older import flows
- **Chained audit log** — each entry is cryptographically linked to the previous one; a deletion or alteration of the history becomes detectable from the administration interface
- **Canonical migrations and schema check** — Linux and Windows startup follow the same migration manifest, and dependent routes refuse to run when a required schema is incomplete

### Fixed

- **Localised login messages** — the authentication API returns stable error codes; the interface correctly translates invalid credentials, locked or disabled accounts and rate limits, without showing a raw English message
- **More robust network map** — degenerate saved layouts are rejected and the unused old D3 graph was removed, which avoids compressed or unreadable maps on load
- **Readable extracted collections** — extracted file permissions are fixed, and `EACCES` errors are no longer hidden as simple missing files
- **Collection navigation** — static child routes display again thanks to the restored outlet in the collection layout
- **Reliable Windows detection** — detectors accept the `EventId` and `EventID` variants, avoiding silently missed events produced by EvtxECmd
- **Consistent CSV/native deduplication** — the hash is computed from the timestamp column actually selected, which avoids re-importing the same event in two forms

### Changed (Runtime & Repository)

- **Runtime base modernised** — backend and frontend images and dependencies moved off their end-of-life versions
- **Simpler database startup** — timeline structure creation was moved to the startup migrations, while archive handling was extracted from the collection router
- **Public repository cleaned up** — source backups, evidence samples and internal tools are no longer tracked; the published repository focuses on the code and resources the product needs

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
  - `analysis` (temp 0.3) — 4-section deep dive: Observation → Hypothesis → ATT&CK Techniques → Recommendations
  - `narrative` (temp 0.5) — executive/legal-quality prose: executive summary + chronological narrative + impact + recommendations; jargon explained inline
- **Analyst Feedback / RLHF-lite** — 👍 / 👎 buttons on each completed assistant message; stored in new `ai_feedback` table (`case_id UUID`, `user_id`, `rating SMALLINT CHECK IN (-1,1)`, `agent_type`, `model`, `msg_ref`, `created_at`); togglable (click again to un-record); fires `POST /cases/:caseId/ai/feedback` asynchronously without blocking the UI
- **Admin active-model selector** (`frontend/src/pages/AdminPage.jsx`) — new accent-bordered "Active model" card above the test section; dropdown of all installed models + "Set" button with 2.5 s "✓ Saved" confirmation; choice persisted to `localStorage` key `heimdall.ai.activeModel`; copilot modal initialises from this key (prefers stored value if model is still installed, falls back to first available model otherwise)
- **Agent selector chips in copilot** (`AiCopilotModal.jsx`) — ⚡ Triage / 🔍 Analysis / 📄 Report chip bar in the footer; active chip highlighted in accent colour; chips disabled while streaming; `agentType` forwarded in the stream request body
- **Default model changed to `qwen3.5:4b`** — optimised for analyst machines without a high-end GPU (3 GB VRAM, CPU-friendly); configurable via `AI_MODEL` env var; `.env.example` updated

### Changed (AI Engine)

- `aiService.ts` no longer imports `http` directly — all Ollama HTTP calls delegated to `aiRouter.ts`; file is now purely DFIR context-building + conversation orchestration
- `chat()` and `chatStream()` accept two new optional parameters: `thinkingMode: ThinkingMode` (default `'no_think'`) and `agentType: AgentType` (default `'analysis'`); both endpoints in `ai.ts` destructure these from the request body

### Added (MODEL_CATALOG)

- `qwen3.5:4b` — tagged `recommandé`, 2.6 GB, Heimdall default
- `qwen3.5:7b` — tagged `qualité`, 4.7 GB
- `qwen3.5:14b` — tagged `deep`, 9 GB, thinking mode recommended
- `qwen2.5:7b` retained as "previous generation — stable and proven"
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
- **Super Timeline UI** — new `🎯 Detections` column (severity-ranked pills: CRIT/HIGH/MED/GREY with per-rule tooltip showing name + MITRE); 3px left-border accent now honors the highest detection severity per row (no full-row neon — "No Christmas Tree rule"); filter drawer gains a `🎯 Hits uniquement` toggle + min-severity dropdown
- **Detection summary banner** — Timeline tab banner showing total hits + per-severity chips + top-3 rule names; auto-fetches `/detections/summary` on tab mount
- **Architecture doc** — `tasks/threat_engine_architecture.md` (Phase 2 deliverable) locking v1 scope at 5 packs / ~60 rules

## [0.9.8] — 2026-04-18 — Evidence Bridge & Analyst Review Foundation

### Added
- **Evidence Bridge** — persistent store (`frontend/src/state/evidenceBridge.js`, Zustand + `localStorage` key `heimdall.evidenceBridge.v1`) sharing pinned forensic rows between Super Timeline and analyst review; keyed by `caseId`, capped at 500 pins/case, dedup on `collection_timeline_id`
- **Super Timeline → Pin UX**
  - Cell right-click menu gains "📌 Pin evidence" (purple accent, with already-pinned / max-pins guards + toast feedback)
  - New keyboard shortcut `P` on the focused row for one-key pinning
- **Pinned-row focus round-trip** — `/super-timeline?caseId=<id>&focus=<collection_timeline_id>` resolves the pinned row in `colFilteredRecords`, auto-expands its ancestor groups if grouping is active, scrolls via `rowVirtualizer.scrollToIndex(..., { align: 'center' })`, opens the details panel, and toasts "🎯 Pinned row located"; the "↗ Timeline" button now uses this URL
- **Pinned evidence tab** (`/cases/:id/workbench`) — new top-level tab in `CaseDetailPage` with Pin icon + pink count badge
  - `WorkbenchEvidenceTab` component: artifact-colored stripe per card, chips (artifact / tool / EID / MITRE), timestamp, host/user
  - Per-row analyst note textarea (auto-persisted), tri-state status (Triage / Confirmed / Reported), unpin, "↗ Timeline" jump-back
  - Toolbar: pin counter (N/500), status filter chips, fuzzy search across description/source/tool/host/user/note, 3 sort modes, Markdown clipboard export, JSON export, "clear pinned evidence"
  - **Findings Board view** — new toggle (List / Board) beside the sort dropdown; kanban with 3 columns (Triage / Confirmed / Reported), native HTML5 drag-and-drop between columns updates status in-place, per-case view preference persisted via `heimdall.wb.view.<caseId>` localStorage key; compact cards show artifact chip, EID, MITRE, description (3-line clamp), host/user/timestamp, analyst note preview (2-line clamp), jump-back + unpin buttons
  - **Backend sync (multi-analyst)** — new `workbench_evidence_pins` table (v2.25 migration) with UUID pin_id, full forensic columns, `tags TEXT[]`, status, note, color; unique partial index `(case_id, collection_timeline_id)` prevents duplicate pinning server-side; new `/api/workbench-pins/:caseId` routes (GET list, POST create, PATCH update, DELETE single, DELETE clear); hybrid Zustand store — optimistic localStorage write then fire-and-forget REST sync; `hydrateFromServer(caseId)` called when the pinned-evidence tab mounts (server wins on reconnect); WebSocket broadcasts `workbench:pin:{added,updated,removed,cleared}` to `case:<id>` room for multi-analyst collaboration
  - **Tamper-evident chain-of-custody ledger** — new `workbench_evidence_audit` append-only table; every mutation (pin / unpin / update / clear) appends one row whose `content_hash = sha256(prev_hash || action || canonical_payload_json)` via a deterministic JSON encoder (keys sorted recursively), forming a verifiable hash chain per case; `GET /api/workbench-pins/:caseId/audit` returns the full ledger plus `{ verified: bool, broken_at: seq|null, count }` for defensibility in legal proceedings
  - **Ledger UI** — new `Ledger` view for pinned evidence (ShieldCheck icon); verification banner surfaces `Chaîne de preuve vérifiée` vs `CHAÎNE ALTÉRÉE` (with `broken_at` seq on break), operation count, distinct-analyst count, and SHA-256 chain-intact indicator; expandable per-entry rows show action-colored chip (pin/update/unpin/clear/import), actor name, UTC timestamp, truncated content hash, pin_id, prev_hash, content_hash, and a pretty-printed payload block; Refresh + Export JSON buttons for offline verification
  - **Live multi-analyst WebSocket sync** — `WorkbenchEvidenceTab` now subscribes to `workbench:pin:{added,updated,removed,cleared}` events on the shared `case:<id>` room (room membership already wired in `CaseDetailPage`); new `applyServer{Pin,Update,Remove,Clear}` store actions apply server-pushed changes **without** re-emitting REST sync, so concurrent analysts see each other's pins, status transitions, and unpins in real time with no echo loop
  - **Persistence Sweep analyzer** — new `Persistance` view (shield icon) runs 11 MITRE detection rules against pinned rows' description/source/tool/host blob: T1547.001 Registry Run Keys, T1547.009 LNK Startup, T1543.003 Windows Services, T1053.005 Scheduled Tasks, T1546.003 WMI Event Subscription, T1197 BITS Jobs, T1037.001 Logon Scripts, T1546.008 Accessibility Features (sethc/utilman/osk IFEO debuggers), T1546.015 COM Hijacking, T1574.011 Service Registry Perms, T1547.004 Winlogon Helper DLL; aggregates a weighted Persistence Score (low/medium/high/critical color bands), shows hits per MITRE technique with click-to-jump-back to Super Timeline
  - **Logon Session Reconstruction analyzer** — new `Sessions` view (logon icon) groups pinned `evtx/hayabusa` events with EID 4624/4625/4634/4647/4648 by extracted `TargetLogonId / LogonId` (regex against description), reconstructs sessions with start/end/duration, decodes LogonType (2=Interactive, 3=Network, 5=Service, 10=RDP…), extracts `Source Network Address` IP, classifies status (open / closed / failed / partial), renders one row per session with colored status stripe, inline event-chip strip (4624 green, 4625 red), jump-back to Super Timeline on chip click
  - **Pin → Report** — new "Report" toolbar button generates a printable forensic findings document (Blob URL, auto-invokes `window.print()`); respects current filters (status / search), fetches case metadata via `casesAPI.get()`, renders cover page (case number, title, investigator, description, generated-at UTC), summary counters, findings grouped by status (Reported → Confirmed → Triage) with accent-colored section headers; each finding includes artifact chip, tool, EID, MITRE, UTC timestamp, description, source, host/user context, analyst note (highlighted block), and a **chain-of-custody table** exposing `pin_id`, `pinned_at` UTC, `pinned_by`, `collection_timeline_id`, `dedupe_hash` for defensibility
- **EVTX per-EventID MITRE map** (`EVTX_MITRE_BY_EID` in `backend/src/routes/collection.js`) — 4624→T1078, 4625→T1110, 4688→T1059, 1102→T1070.001, 7045→T1543.003, 4698→T1053.005 applied for both `evtx` and `hayabusa` artifacts
- **Hayabusa forensic enrichment** — description regex extraction of ext/path/src_ip/dst_ip/details; INSERT extended from 20 to 25 columns so v2.23 unified fields populate at parse time
- **`hydrateTimelineRow`** — backend-side derivation of missing v2.23 columns (tool, event_id, ext, host_name, user_name, process_name, path, timestamp_kind) from `raw` JSON at GET time; applied to both Elasticsearch and Postgres response paths so legacy docs predating v2.23 no longer render blank TOOL/EID/EXT
- **`db/migrate_v2.24.sql`** — idempotent backfill for legacy rows (1679 tool/event_id rows + per-EventID MITRE for 6 event IDs)
- **Universal toolbar collapse** — `tl.toolbarCollapsed` localStorage flag now honored in all Super Timeline modes, freeing ~110-140 px of vertical table space
- **Architecture proposal** — `tasks/workbench_vs_timeline_architecture.md` documenting the analyst-review vs Timeline split (shell, Evidence Bridge, typography enforcement, build sequence)

### Changed
- **Super Timeline investigation tabs pruned** — reduced from 13 to 6 tabs (Timeline, MITRE, Persistance, IoA, Kill Chain, Export) to match real DFIR workflows; removed low-signal/overlapping views: Gantt, Heatmap, Concealment, Processes, Cluster, Multi-host, AI (AI remains accessible via the global Copilot modal `Ctrl+I`); command palette entries and tab-navigation hotkeys updated accordingly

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
- **Admin → About** — new tab with collapsible credits table listing all integrated open-source DFIR tools (EZ Tools / MIT, Hayabusa / GPL 3.0, VolWeb / MIT, Volatility 3 / Volatility Software License)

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
- **DoD compliance** — Hard delete 7-pass with audit log (`wipe_standard: 'DoD 5220.22-M'`)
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
- **Live chat per case** — Socket.io + DB persistence, floating panel, unread badge
- **Universal CSV export** — full-export from backend, configurable delimiter
- **Export STIX 2.1** — IOC bundle with STIX patterns, downloadable from case detail
- **Enriched PDF report** — Triage scores §6, YARA §7, Threat Intel §8, Kill Chain §9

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
