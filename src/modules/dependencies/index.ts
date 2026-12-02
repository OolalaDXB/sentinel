/**
 * Module « dependencies » (schéma modules/dependencies/001) : les échéances
 * et quotas des dépendances externes. La base décide des paliers ; ce module
 * dit, pour l'écran, où en est chaque dépendance.
 */

export interface DependencyRow {
  key: string;
  label: string;
  enabled: boolean;
  expires_at: string | null;
  quota: number | null;
  used: number | null;
  usage_source: 'manual' | 'host';
  note: string | null;
  last_refusal_at: string | null;
  last_refusal: string | null;
}

export interface DependencyList { enabled: boolean; dependencies: DependencyRow[] }

export type DependencyState = 'refused' | 'expired' | 'expiring' | 'quota' | 'ok' | 'unknown';

/** Le palier d'échéance que la base appliquerait (14 jours, 3 jours, dépassée). */
export function expiryStep(expiresAt: string | null, now: Date): '14' | '3' | 'expired' | null {
  if (!expiresAt) return null;
  const days = (new Date(expiresAt).getTime() - now.getTime()) / 86_400_000;
  if (days <= 0) return 'expired';
  if (days <= 3) return '3';
  if (days <= 14) return '14';
  return null;
}

/** L'état d'une dépendance, le plus grave d'abord ; sans échéance ni quota, « inconnu ». */
export function dependencyState(d: DependencyRow, now: Date): DependencyState {
  if (d.last_refusal_at && now.getTime() - new Date(d.last_refusal_at).getTime() < 7 * 86_400_000) return 'refused';
  const step = expiryStep(d.expires_at, now);
  if (step === 'expired') return 'expired';
  if (step) return 'expiring';
  if (d.quota != null && d.used != null && d.used >= 0.8 * d.quota) return 'quota';
  if (!d.expires_at && d.quota == null) return 'unknown';
  return 'ok';
}
