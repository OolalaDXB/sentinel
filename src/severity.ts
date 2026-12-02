/**
 * La GRAVITÉ d'un problème : faut-il agir maintenant, surveiller, ou rien ?
 *
 * Origine : le 2026-11-09, l'exploitant du premier hôte a vu « 5 critiques »
 * au cockpit et a cru le site en panne. Toutes les erreurs nouvelles étaient
 * « critiques » par construction, y compris une requête interrompue (onglet en
 * veille) et un doublon refusé par la base (référence déjà prise) — des refus
 * ATTENDUS, sans rien à corriger.
 *
 * Trois niveaux :
 *   - `urgent` : quelque chose est cassé pour les gens, ou la sécurité est en
 *     cause — à traiter tout de suite ;
 *   - `watch`  : un défaut réel mais limité — à traiter, pas dans l'heure ;
 *   - `info`   : un refus attendu ou une coupure du réseau de la personne —
 *     rien à corriger, et donc rien à faire corriger (`actionable` faux).
 *
 * Module PUR : il ne lit que la forme du problème, jamais l'hôte.
 */
import { isAborted } from './normalize.ts';
import { dataFailureFromTitle } from './data.ts';

export type IssueSeverity = 'urgent' | 'watch' | 'info';

export type SeverityReason =
  | 'regression'
  | 'security'
  | 'outage'
  | 'crash'
  | 'server_error'
  | 'widespread'
  | 'access_denied'
  | 'user_report'
  | 'performance'
  | 'task'
  | 'isolated'
  | 'expected_refusal'
  | 'network'
  | 'aborted'
  | 'version_drift'
  | 'business_quiet'
  | 'dependency'
  | 'data_finding'
  | 'blocks_checkout';

export const SEVERITY_REASONS: readonly SeverityReason[] = [
  'regression', 'security', 'outage', 'crash', 'server_error', 'widespread', 'access_denied',
  'user_report', 'performance', 'task', 'isolated', 'expected_refusal', 'network', 'aborted', 'version_drift', 'business_quiet', 'dependency', 'data_finding', 'blocks_checkout',
];

export interface SeverityInput {
  errorType?: string | null;
  code?: string | null;
  message?: string | null;
  fingerprint?: string | null;
  /** Personnes distinctes touchées (0 si inconnu). */
  users?: number | null;
  occurrences?: number | null;
  /** Revenu après avoir été résolu. */
  regressed?: boolean | null;
  /** Module impact : un client a rencontré l'erreur sur le chemin du paiement (panier, caisse). */
  blocksCheckout?: boolean | null;
  /**
   * Refus de données : la table et l'opération. Sans elles, un code « attendu »
   * (doublon, contrainte…) n'est JAMAIS bénin : on ne sait pas ce qu'il touche.
   * À défaut, elles se relisent sur le titre d'un refus capturé.
   */
  resource?: string | null;
  operation?: string | null;
  /**
   * Tables de SAISIE de l'hôte : celles où un refus attendu (doublon,
   * contrainte) vient d'une saisie que la personne corrige elle-même. Toute
   * autre table — et toute table nouvelle — reste alertable : liste absente,
   * aucun refus n'est bénin.
   */
  inputResources?: ReadonlySet<string> | readonly string[] | null;
}

/** Les opérations où un refus attendu vient d'une saisie de la personne. */
const WRITE_OPERATIONS = new Set(['insert', 'update', 'upsert', 'delete']);

/**
 * Un code SQL « attendu » n'est un refus normal que si l'on sait CE qu'il
 * touche : une ÉCRITURE, sur une table que l'hôte a déclarée de SAISIE. Par
 * défaut — table inconnue, nouvelle, lecture, appel de fonction — il alerte.
 * La même règle vit en base (`sentinel_expected_refusal`) pour la décision
 * d'alerte : les deux sont tenues égales par le test de l'hôte.
 */
export function isExpectedDataRefusal(
  code: string | null | undefined,
  resource: string | null | undefined,
  operation: string | null | undefined,
  input?: ReadonlySet<string> | readonly string[] | null,
): boolean {
  if (!code || !EXPECTED_SQLSTATES.has(code)) return false;
  if (!resource || !operation || !WRITE_OPERATIONS.has(operation) || !input) return false;
  const list = input instanceof Set ? input : new Set(input as readonly string[]);
  return list.has(resource);
}

export interface SeverityVerdict {
  level: IssueSeverity;
  reason: SeverityReason;
  /** Y a-t-il quelque chose à corriger ? Faux ⇒ aucun prompt de correction. */
  actionable: boolean;
}

/** Au-delà, une erreur n'est plus « isolée ». */
export const WIDESPREAD_USERS = 3;
export const WIDESPREAD_OCCURRENCES = 20;

/** Refus que la base OPPOSE à une saisie : doublon, clé étrangère, contrainte, valeur invalide. */
export const EXPECTED_SQLSTATES: ReadonlySet<string> = new Set(['23505', '23503', '23514', '23502', '22P02', '22001', '22003', '22007', '22008']);
/** Code métier levé par une garde (`PRODUCT_…`, `ORDER_…:détail`). */
const BUSINESS_CODE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?::|$)/;
const NETWORK = /Failed to fetch|NetworkError|Load failed|network request failed|ERR_INTERNET_DISCONNECTED/i;

export function issueSeverity(input: SeverityInput): SeverityVerdict {
  const type = input.errorType ?? '';
  const code = input.code ?? '';
  const message = (input.message ?? '').trim();
  const fp = input.fingerprint ?? '';
  const users = Number(input.users ?? 0);
  const occurrences = Number(input.occurrences ?? 0);
  const v = (level: IssueSeverity, reason: SeverityReason): SeverityVerdict => ({ level, reason, actionable: level !== 'info' });

  // Un client bloqué sur le chemin du paiement : de l'argent qui ne rentre pas.
  if (input.blocksCheckout) return v('urgent', 'blocks_checkout');

  // Ce que Sentinel a ouvert lui-même (ses codes ressemblent à des codes
  // métier : ils passent AVANT le refus attendu).
  if (fp.startsWith('guard_finding:')) return v('urgent', 'security');
  if (fp.startsWith('uptime_down:')) return v('urgent', 'outage');
  // Ce qui tourne n'est pas ce que dit le dépôt (module versions). Une
  // migration fusionnée qui attend sa pose (moins de 24 h) se surveille.
  if (fp.startsWith('version_pending:')) return v('watch', 'version_drift');
  if (fp.startsWith('version_drift:')) return v('urgent', 'version_drift');
  if (fp.startsWith('monitor_failed:') || fp.startsWith('monitor_missed:')) return v('watch', 'task');
  if (fp.startsWith('monitor_drill:')) return v('info', 'task');
  if (fp.startsWith('monitor_unproven:')) return v('watch', 'task');
  // Une activité qui s'arrête (module quiet) : à regarder, jamais urgent.
  if (fp.startsWith('quiet:')) return v('watch', 'business_quiet');
  // Dépendances externes (module dependencies) : une clé refusée ou expirée
  // casse tout de suite ; quinze jours ou un quota à 80 % se surveillent.
  if (fp.startsWith('dependency_refused:') || /^dependency_expiry:.+:(3|expired)$/.test(fp)) return v('urgent', 'dependency');
  if (fp.startsWith('dependency_expiry:') || fp.startsWith('dependency_quota:')) return v('watch', 'dependency');
  // Un constat de données de l'hôte (module findings) : à arbitrer, jamais urgent.
  if (fp.startsWith('finding:')) return v('watch', 'data_finding');
  if (fp.startsWith('perf_regression:')) return v('watch', 'performance');
  if (code === 'USER_REPORT' || fp.startsWith('user_report:')) return v('watch', 'user_report');

  // Rien à corriger : ce qui vient de la personne ou de son réseau.
  if (isAborted(null, message)) return v('info', 'aborted');
  if (type === 'network' || NETWORK.test(message)) return v('info', 'network');
  const target = input.resource && input.operation
    ? { resource: input.resource, operation: input.operation }
    : dataFailureFromTitle(message);
  if (isExpectedDataRefusal(code, target?.resource, target?.operation, input.inputResources)
      || (code === 'P0001' && BUSINESS_CODE.test(message)) || BUSINESS_CODE.test(code)) {
    return v('info', 'expected_refusal');
  }

  if (input.regressed) return v('urgent', 'regression');
  if (type === 'render') return v('urgent', 'crash');
  if (type === 'edge_function') return v('urgent', 'server_error');
  if (users >= WIDESPREAD_USERS || occurrences >= WIDESPREAD_OCCURRENCES) return v('urgent', 'widespread');
  if (type === 'permission_denied' || code === '42501') return v('watch', 'access_denied');
  return v('watch', 'isolated');
}
