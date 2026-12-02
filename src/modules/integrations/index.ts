/**
 * Module « integrations » (schéma modules/integrations/001) : Slack et Jira,
 * prêts et ÉTEINTS. La base décide si une intégration est prête et garde la
 * trace ; ce module vérifie les requêtes des tiers, bâtit messages et tickets,
 * et appelle leurs API par un `fetch` que l'hôte fournit.
 */
export * from './slack.ts';
export * from './jira.ts';

export type IntegrationProvider = 'slack' | 'jira';

/** Pourquoi une intégration est inerte, tel que la base le rend. */
export type IntegrationReason = 'disabled' | 'config_missing' | 'no_host_hook' | 'secret_missing' | 'unknown_provider';

export interface IntegrationState {
  provider: IntegrationProvider;
  ready: boolean;
  reason: string | null;
}

/** La famille d'une raison (`secret_missing:bot_token` → `secret_missing`) et son détail. */
export function integrationReason(reason: string | null): { kind: IntegrationReason | null; detail: string | null } {
  if (!reason) return { kind: null, detail: null };
  const [kind, detail] = reason.split(':');
  const known: IntegrationReason[] = ['disabled', 'config_missing', 'no_host_hook', 'secret_missing', 'unknown_provider'];
  return { kind: known.includes(kind as IntegrationReason) ? (kind as IntegrationReason) : 'unknown_provider', detail: detail ?? null };
}
