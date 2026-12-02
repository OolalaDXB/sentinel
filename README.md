# Sentinel

Suivi d'erreurs **extractible**, sur le modèle de RLS Guard : un cœur pur sans
code de l'hôte, un schéma SQL installé dans la base de l'hôte, et une preuve
qui doit réussir **et** échouer. SILLON en est le premier hôte (cockpit,
lot 3, 2026-11-07). **Ce dépôt est une PUBLICATION** du dossier `packages/sentinel` de
[OolalaDXB/BEAUX](https://github.com/OolalaDXB/BEAUX), qui en est la source
(depuis le 2026-12-02) ; le commit publié est dans `UPSTREAM.json`. On ne modifie
rien ici : un changement se fait dans BEAUX, puis se republie. Un hôte en garde
une COPIE FIGÉE, jamais modifiée sur place.

## Installer dans un nouvel hôte

1. **Recopier** `src/`, `sql/` et `test/` tels quels, et noter le commit de
   BEAUX copié (SILLON : `packages/sentinel`, recopié pour Deno par son
   `scripts/sentinel-sync.mjs`). Ne jamais modifier la copie : un changement se
   fait ici, puis se recopie.
2. **Écrire les trois crochets obligatoires** contre les données de l'hôte —
   `sentinel_host_tenant`, `sentinel_host_is_operator`, `sentinel_host_alert`
   (voir « Contrat de l'hôte ») —, AVANT le schéma, et `auth.uid()` si l'hôte
   n'a pas le schéma `auth`. Les autres crochets sont facultatifs : un module
   dont le crochet manque ne fait rien, il ne casse pas.
3. **Poser le schéma dans l'ordre de `sql/INSTALL_ORDER`**, par les migrations
   de l'hôte. Le schéma se rejoue sans dégât : une mise à jour repose les
   fichiers changés.
4. **Brancher le code** (« Côté code, l'hôte fournit » ci-dessous) : une
   fonction de réception, le SDK navigateur, l'enrobage des fonctions serveur.

`scripts/db-test.sh` fait exactement les étapes 2 et 3 avec l'hôte le plus
petit qui soit (`sql/tests/_host_stub.sql`), deux fois de suite, sur une base
jetable, puis éprouve le contrat de base (`sql/tests/core_contract.sql`) :

```bash
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres npm run test:sentinel:db
```

`test/self-contained.test.ts` tient la promesse : aucun import hors du paquet,
tout crochet appelé par le SQL déclaré ici, chaque fichier du schéma listé une
fois dans `sql/INSTALL_ORDER`.

## Ce que fait le socle (lot 3)

| Problème constaté dans SILLON | Ce que fait Sentinel |
|---|---|
| « [object Object] » pour toute erreur Supabase | `normalizeError` lit message, code SQLSTATE / PostgREST, détail, indice |
| Rien de global : seules les erreurs attrapées à la main partaient | `createSentinel().install(window)` : `error`, `unhandledrejection`, navigations |
| Le portail toujours « sans boutique » | La boutique PRÉTENDUE est vérifiée en base par le crochet de l'hôte |
| Le jeton d'un lien magique dans l'adresse | Requête et fragment retirés, e-mails / JWT / clés masqués, navigateur PUIS serveur |
| Journal écrit sans compte et sans limite | 64 Ko par événement, 30 / minute par clé, 600 / minute au total ; empreinte recalculée par le serveur |
| 343 lignes isolées | Un problème par empreinte (type + pile de l'application, à défaut message normalisé) |

## Exploitation (schéma 002, lot 4a)

| Besoin | Ce que fait Sentinel |
|---|---|
| Trier | non résolu → en cours → résolu / ignoré (`sentinel_set_issue_status`) ; ignorer exige un motif ; historique avec l'auteur |
| Voir revenir | un résolu qui revient redevient non résolu : RÉGRESSION comptée, inscrite, alertée ; un ignoré n'alerte jamais |
| Être prévenu | trois règles (`new_issue`, `regression`, `frequency`), plafond de 10 alertes par heure, résultat inscrit (`sentinel_alerts`) |
| Ne pas tout garder | `sentinel_purge(jours)` : événements de plus de N jours (30 au moins) ; problèmes et historique restent |
| Lire | `sentinel_issue_list`, `sentinel_issue_detail`, `sentinel_alert_rules_list` : exploitant seul |

## Versions et source maps (schéma 003, lot 4b)

`sourcemap.ts` lit une pile minifiée avec la source map de SA version
(`parseStackFrames`, `originalPositionFor`, `symbolicateStack`), sans
dépendance. `isMinifiedName` écarte de l'empreinte les noms du minifieur, qui
changent à chaque build. `003_releases.sql` : `sentinel_releases` (inscrite par
le service), `sentinel_release_list` et `sentinel_event_stack` (exploitant).
L'hôte garde les maps à part, jamais servies au public.

## Fichiers

```
src/types.ts        format commun d'un événement (v1) et plafonds
src/scrub.ts        ce qui ne sort jamais : e-mails, jetons, requête, fragment
src/normalize.ts    une erreur de n'importe quelle forme → NormalizedError
src/fingerprint.ts  empreinte stable (FNV-1a 32 bits, identique partout)
src/breadcrumbs.ts  fil des dernières actions
src/event.ts        buildEvent (SDK) et validateEvent (serveur, ne croit rien)
src/browser.ts      SDK navigateur : écoute, dédoublonnage, débit, envoi qui ne lève jamais
src/deno.ts         SDK Deno : withSentinel(handler) pour les edge functions
src/lifecycle.ts    statuts, gestes proposés, règles d'alerte
sql/001_sentinel.sql schéma de référence (problèmes, événements, débit, réception)
sql/002_lifecycle.sql cycle de vie, régressions, règles d'alerte, purge
src/sourcemap.ts    lire une pile minifiée avec sa source map
src/data.ts         refus de données : objet, opération, code, valeurs expurgées
src/modules/monitors règle d'état d'un moniteur (module facultatif)
sql/003_releases.sql versions, piles lisibles
sql/004_release_purge.sql purge des source maps
sql/005_db_context.sql diagnostic de base au premier événement
sql/006_triage.sql  recherche, attribution, fusion, sourdine, retours, sessions, résumé
sql/007_module_settings.sql interrupteurs des modules
sql/modules/performance/001_performance.sql Web Vitals, requêtes lentes
sql/modules/performance/002_verdicts.sql verdicts sain / dégradé / insuffisant (fenêtre glissante)
sql/modules/uptime/001_uptime.sql moniteurs HTTP
sql/modules/uptime/002_purge.sql purge des vérifications (mot de suppression)
sql/modules/guard/001_guard.sql rapports d'un garde de RLS
sql/modules/guard/002_coverage.sql contrôles COVERAGE et EXCEPTIONS du garde (liste fermée)
src/session.ts      battement de session anonyme (santé des versions)
sql/modules/monitors/001_monitors.sql moniteurs de tâches
sql/modules/monitors/002_unknown_cadence.sql cadence inconnue = état inconnu
sql/modules/monitors/003_schedule.sql retard jugé sur l'horaire de l'hôte
sql/modules/monitors/004_drills.sql exercice quotidien silencieux, synthèse
src/modules/versions verdict d'alignement des versions (module facultatif)
sql/modules/versions/001_versions.sql site, migrations, fonctions comparés au dépôt
src/modules/quiet   règle du silence métier (module facultatif)
sql/modules/quiet/001_quiet.sql silence métier : attendu contre reçu, par jour
src/modules/dependencies état d'une dépendance externe (module facultatif)
sql/modules/dependencies/001_dependencies.sql échéances, quotas et refus des dépendances
src/modules/findings empreinte d'un constat de l'hôte (module facultatif)
sql/modules/findings/001_findings.sql constats de données de l'hôte dans le tri
src/modules/impact  impact d'un problème (module facultatif)
sql/modules/impact/001_impact.sql impact servi à l'exploitant
src/modules/integrations  Slack et Jira : signatures, messages, tickets (module facultatif)
sql/modules/integrations/001_integrations.sql réglages, correspondances, traces, tickets
src/modules/report  mémoire de console masquée, signalement (module facultatif)
sql/modules/report/001_report.sql réception d'un signalement
sql/modules/report/002_attachments.sql pièces jointes (références vérifiées par l'hôte)
test/               tests du paquet seul
```

Les imports internes portent l'extension `.ts` : le même code tourne sous
Vite, Node et Deno sans réécriture.

## Contrat de l'hôte

Tout ce qui dépend d'un hôte passe par ces crochets, et par eux seuls. Le
paquet n'en suppose aucun autre ; `sentinel-extractability.test.ts` (dans le
premier hôte) rougit sur un crochet utilisé sans être déclaré ici. Chaque
crochet est une fonction SQL `public`, `SECURITY DEFINER`, sans droit pour
les rôles clients, définie AVANT le schéma qui l'appelle. Une garde rend
strictement vrai ou faux, jamais NULL.

| Crochet | Requis par | Rôle |
|---|---|---|
| `public.sentinel_host_tenant(p_claimed uuid, p_user uuid) RETURNS uuid` | 001 (obligatoire) | le tenant de l'événement si l'utilisateur lui appartient, sinon NULL — jamais la valeur prétendue telle quelle |
| `public.sentinel_host_is_operator() RETURNS boolean` | 002 (obligatoire) | l'appelant courant peut-il trier (strictement vrai ou faux) |
| `public.sentinel_host_alert(p_kind text, p_issue uuid, p_payload jsonb) RETURNS boolean` | 002 (obligatoire) | envoie une alerte par le canal de l'hôte ; vrai si partie ; ne lève jamais. `p_kind` : `new_issue`, `regression`, `frequency`, `weekly` (006), `guard_block` (module guard) et `drill_summary` (module moniteurs, 004), ces trois derniers avec `p_issue` NULL. Pendant un exercice automatique (moniteurs, 004), le réglage `sentinel.alert_silent` vaut `on` : l'hôte peut ne rien envoyer et rendre vrai |
| `public.sentinel_host_db_context(p_text text, p_resource text, p_seen_at timestamptz) RETURNS jsonb` | 005 (facultatif) | diagnostic de base d'un problème : règles d'accès, droits, migration qui touche l'objet. Absent ⇒ rien n'est rempli |
| `public.sentinel_host_input_resources()` → `TABLE (resource text)` | 008 (facultatif) | les tables de SAISIE de l'hôte, où un refus « attendu » de la base (doublon, contrainte…) se corrige par la personne : « pour information », sans alerte. Toute autre table, nouvelle comprise, alerte. Absent ⇒ aucune table de saisie : tout refus alerte |
| `public.sentinel_host_operators()` → `TABLE (user_id uuid, label text)` | 006 (facultatif) | les exploitants à qui un problème peut être attribué. Absent ⇒ personne n'est désignable |
| `public.sentinel_host_slow_operations(p_since timestamptz)` → `TABLE (operation text, duration_ms integer, at timestamptz, actor_key text, actor_label text)` | module performance (facultatif) | le journal des lenteurs DE L'HÔTE, avec l'acteur ; absent ⇒ « non disponible » |
| `public.sentinel_host_http_request(p_url text, p_timeout_ms integer) RETURNS bigint` | module uptime (facultatif) | part une requête GET SANS attendre et rend sa référence |
| `public.sentinel_host_http_responses(p_refs bigint[])` → `TABLE (ref bigint, status_code integer, error text, timed_out boolean, responded_at timestamptz)` | module uptime (facultatif) | les réponses arrivées : la PREUVE ; absentes une heure ⇒ échec |
| `public.sentinel_host_guard_history()` → `TABLE (source text, verdict text, run_at timestamptz, summary jsonb, run_url text)` | module guard (facultatif) | le dernier verdict de chaque contrôle que l'hôte tenait déjà ; absent ⇒ pas d'historique |
| `public.sentinel_host_monitor_proofs()` → `TABLE (name text, last_success_at timestamptz, last_failure_at timestamptz, last_error text, observed_every_minutes integer)` | module moniteurs | les PREUVES de passage des tâches planifiées. Absent ⇒ le module ne fait rien |
| `public.sentinel_host_monitor_schedule()` → `TABLE (name text, schedule text, due_at timestamptz)` | module moniteurs, schéma 003 (facultatif) | l'HORAIRE des tâches que l'hôte planifie : `due_at` = l'instant après lequel l'absence d'une preuve plus récente est un retard, marge comprise. Absent, ou `due_at` NULL ⇒ la cadence apprise s'applique ; une cadence réglée à la main l'emporte |
| `public.sentinel_host_monitor_work()` → `TABLE (name text, last_work_at timestamptz)` | module moniteurs, schéma 005 (facultatif) | le dernier passage qui a VRAIMENT traité quelque chose ; une preuve « rien à faire » dit que la tâche tourne, pas qu'elle a travaillé. Absent ⇒ « dernier traitement utile » non renseigné |
| `public.sentinel_host_applied_migrations()` → `TABLE (version text)` | module versions (facultatif) | les versions de migration POSÉES dans la base de l'hôte ; absent ⇒ les migrations ne sont pas comparées (« illisibles ») |
| `public.sentinel_host_activity_counts(p_from date, p_to date)` → `TABLE (signal text, scope text, day date, n integer)` | module quiet (facultatif) | ce qui DEVRAIT arriver, compté par jour, signal et périmètre (un jour absent compte zéro) ; jamais une donnée personnelle. Absent ⇒ le module ne fait rien. L'hôte choisit le canal d'un problème `quiet:` dans `sentinel_host_alert` |
| `public.sentinel_host_dependency_usage()` → `TABLE (key text, used numeric, quota numeric)` | module dependencies (facultatif) | l'usage MESURÉ d'une dépendance (quota ce mois…) ; remplace la saisie pour ces clés. Absent ⇒ seule la saisie compte. L'hôte signale un refus 401/403 par `sentinel_dependency_refusal(clé, détail)` (service seul) |
| `public.sentinel_host_findings()` → `TABLE (key text, source text, title text, acknowledged boolean, note text)` | module findings (facultatif) | les constats de données OUVERTS de l'hôte ; accusé ⇒ problème ignoré, disparu ⇒ résolu. L'hôte choisit le canal dans `sentinel_host_alert` |
| `public.sentinel_host_issue_impact(p_issue uuid) RETURNS jsonb` | module impact (facultatif) | ce qu'un problème coûte : `{clients, staff, anonymous, checkout_blocked, pending_orders:[{currency,count,total}]}` — jamais un nom ni une adresse. La gravité devient urgente quand `blocksCheckout` est vrai (`issueSeverity`) |
| `public.sentinel_host_integration_secret(p_provider text, p_name text) RETURNS text` | module integrations (facultatif) | le secret demandé (Slack : `bot_token`, `signing_secret` ; Jira : `email`, `api_token`, `webhook_secret`), lu dans le coffre de l'hôte, ou NULL. Absent ou NULL ⇒ l'intégration est inerte et dit lequel manque ; aucun secret n'est stocké par le paquet. L'hôte appelle Slack et Jira depuis ses fonctions serveur avec `sentinel_integration_credentials` (service seul), après avoir vérifié la signature de chaque requête entrante |
| `public.sentinel_host_report_attachments(p_user uuid, p_refs jsonb) RETURNS jsonb` | module report, schéma 002 (facultatif) | parmi les références de pièces jointes d'un signalement, rend celles qui sont VRAIMENT à cet utilisateur (`[{ref, type, size}]`) ; absent ⇒ le signalement part sans pièce jointe |

Le schéma 002 utilise aussi `auth.uid()` pour nommer l'auteur d'un geste :
un hôte qui n'a pas ce schéma le définit (rendre NULL suffit).

Côté code, l'hôte fournit :

1. **Une fonction de réception** qui valide le corps (`validateEvent`), lit
   l'utilisateur dans le jeton VÉRIFIÉ (jamais dans le corps), choisit une clé
   de débit (utilisateur, à défaut empreinte de l'adresse IP) et appelle
   `sentinel_ingest` en service_role.
2. **Le contexte** du SDK navigateur : surface d'une adresse, version
   déployée, jeton de session, tenant affiché.
3. **Pour les fonctions serveur** (`withSentinel`, `must`) : un écrivain
   (`write`), un interrupteur (`enabled`), et `defer` pour qu'un envoi
   survive à la réponse. L'enrobage ne change JAMAIS une réponse : il relève
   la même exception, rend le même objet `Response`, n'attend aucun envoi.
4. **Pour les refus de données du navigateur** : un point d'observation des
   réponses du client de base qui appelle `captureDataFailure` — objet,
   opération, statut, code ; jamais une valeur.

## Échecs silencieux (schéma 005 et module moniteurs, lot 2)

| Besoin | Ce que fait Sentinel |
|---|---|
| Un refus d'écriture que personne ne lit | `captureDataFailure` / `must` : empreinte OBJET + OPÉRATION + CODE ; message expurgé de ses valeurs, détail retiré |
| Une écriture qui devait toucher une ligne | `must(…, { expectRows: true })` : code `SENTINEL_NO_ROWS` |
| Une fonction serveur qui rend 5xx sans lever | `withSentinel` l'inscrit, rend la même réponse |
| Savoir quoi corriger côté base | `db_context` posé au premier événement par `sentinel_host_db_context` |
| Une tâche planifiée devenue muette | module `monitors` : retard ou échec ⇒ UN problème `monitor_missed:` / `monitor_failed:` ; « Éprouver » vérifie que l'alerte part |

## Trier comme une équipe (schéma 006, lot 3)

| Besoin | Ce que fait Sentinel |
|---|---|
| Retrouver un problème | `sentinel_issue_search(filtres, curseur, limite)` : texte, statuts, surface, tenant, version, période, « assigné à moi », régressions ouvertes ; curseur `(last_seen_at, id)` ; comptes par statut |
| Se répartir le travail | `sentinel_issue_assign`, `sentinel_issue_comment`, journal `sentinel_issue_activity` |
| Deux empreintes, un seul défaut | `sentinel_issue_merge(source, cible)` : alias d'empreinte ; les événements à venir vont à la cible ; `sentinel_issue_unmerge` rend l'état d'avant ; ni chaîne ni cycle |
| Faire taire un bruit connu | `sentinel_issue_mute(problème, jusqu'au, N événements)` ; compté, jamais alerté ; une régression lève la sourdine |
| Santé d'une version | `createSessionHealth` (navigateur) : un battement ANONYME par session et par version, « crashed » sur erreur non attrapée ; `sentinel_release_health` : taux sans plantage, NULL sans session |
| Ce que l'utilisateur faisait | chaque événement porte `context.client_event_id` (tiré au hasard) ; `sentinel_feedback_submit` rattache un retour à CET événement, une fois, dans l'heure |
| La semaine en une lecture | `sentinel_weekly_digest(fuseau, heure)` : le lundi, une fois, par `sentinel_host_alert('weekly', …)` ; interrupteur `weekly_digest` |

La réception version 6 résout les alias et applique la sourdine. Aucune
fonction ne supprime : défaire une fusion désactive l'alias.

## Modules

Un module est FACULTATIF : `src/modules/<nom>/` (règle pure, alias
`@sentinel/<nom>` chez l'hôte) et `sql/modules/<nom>/` (schéma). Le cœur ne
l'importe jamais ; absent, rien ne casse. Interrupteur en base :
`sentinel_settings` (clé du module), éteint par défaut.

- `monitors` — tâches muettes (lot 2). Schéma 002 : une tâche sans cadence
  connue naît sans cadence (`unknown`), jamais « toutes les minutes ».
- `report` — « Signaler un bug » : texte libre et, si la personne le coche,
  les dernières lignes de sa console (`createConsoleBuffer`, masquées À
  L'AJOUT, la console d'origine toujours appelée). `buildUserReport` assemble,
  `parseUserReport` relit côté serveur sans rien croire ;
  `sentinel_report_submit` (service seul) exige un compte vérifié, 3 par
  minute et 20 par heure, et en fait un événement ordinaire, code
  `USER_REPORT`, un problème par signalement, console dans le fil d'actions
  (`log`). Schéma 002 : jusqu'à 3 PIÈCES JOINTES (capture d'écran, fichier),
  que l'hôte range lui-même ; le signalement n'en porte que les références,
  et `sentinel_host_report_attachments` dit lesquelles sont vraiment à
  l'auteur (sans lui, rien n'est joint, le texte part quand même).
- `performance` — Web Vitals par route et version (histogramme de classes de
  10 %, p50 / p75 / p95, régression du p75 au-delà de +20 %), requêtes lentes
  lues chez l'hôte avec leur acteur (lot 4). `collectWebVitals`,
  `normalizeRoute` ; interrupteur `vitals_check`.
- `uptime` — moniteurs HTTP : la preuve est la réponse, N échecs d'affilée ⇒
  problème `uptime_down`, rétabli ⇒ résolu (lot 4). Interrupteur `http_monitors`.
  Schéma 002 : `sentinel_http_checks_purge(jours)`, 30 jours au moins — il
  contient un mot de suppression, à poser sous l'enveloppe de l'hôte (lot 5).
- `guard` — les rapports d'un garde de RLS, au format EXACT
  `rls-guard-evidence/1` (lot 5). Le module ne lit que cette SORTIE, il
  n'importe rien de l'outil. Une erreur (code 2) s'inscrit `error`, jamais
  `pass` ; `not-run` n'est jamais un succès ; une violation, sans identifiant,
  a pour empreinte invariant + texte normalisé ; nouvelle, revenue ou résolue
  puis présente ⇒ problème `guard_finding:` ; disparue ⇒ « absente depuis »,
  jamais résolue d'office ; bloquant ⇒ `sentinel_host_alert('guard_block')`.
  `parseGuardSubmission` refuse tôt ; la base revérifie tout.

## Tests

`npx vitest run packages/sentinel` : tests du paquet seul, imports relatifs.

## Mettre à jour

Modifier le dépôt `sentinel`, puis recopier ici `src/`, `sql/` et `test/`,
lancer `npm run sync:sentinel` et reporter chaque nouveau fichier `sql/…`
entre les marqueurs `sentinel:sql:<nom>` d'une nouvelle migration : les tests
de l'hôte vérifient l'égalité.
