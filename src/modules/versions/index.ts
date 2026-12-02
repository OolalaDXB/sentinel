/**
 * Module « versions » (schéma modules/versions/001) : ce qui tourne est-il ce
 * que dit le dépôt ? La base compare et alerte ; ce module lit son état pour
 * l'écran, sans rien recalculer.
 */

export type VersionComponent = 'site' | 'migrations' | 'functions';

export const VERSION_COMPONENTS: readonly VersionComponent[] = ['site', 'migrations', 'functions'];

export interface VersionComponentState {
  aligned: boolean;
  since: string;
  checked_at: string;
  details: {
    expected?: string;
    readable?: boolean;
    missing?: string[];
    unknown?: string[];
    behind?: Array<{ name: string; expected: string; deployed: string | null }>;
  };
}

export interface VersionStatus {
  enabled: boolean;
  manifest: { commit: string; received_at: string; since_version: string | null; migrations: number; functions: number } | null;
  components: Partial<Record<VersionComponent, VersionComponentState>>;
}

export type VersionVerdict = 'off' | 'no_manifest' | 'unchecked' | 'aligned' | 'drift';

/** Le verdict d'ensemble : un composant jamais contrôlé n'est pas « aligné ». */
export function versionVerdict(s: VersionStatus | null | undefined): VersionVerdict {
  if (!s || !s.enabled) return 'off';
  if (!s.manifest) return 'no_manifest';
  const states = VERSION_COMPONENTS.map((c) => s.components[c]);
  if (states.some((x) => !x)) return 'unchecked';
  return states.every((x) => x!.aligned) ? 'aligned' : 'drift';
}

/** Ce qui diverge, nommé : migrations manquantes ou inconnues, fonctions en retard, commit attendu. */
export function driftItems(component: VersionComponent, state: VersionComponentState | undefined, max = 10): string[] {
  if (!state || state.aligned) return [];
  const d = state.details ?? {};
  const items = component === 'site' ? [d.expected ?? '?']
    : component === 'migrations' ? [...(d.missing ?? []).map((v) => `−${v}`), ...(d.unknown ?? []).map((v) => `+${v}`)]
    : (d.behind ?? []).map((f) => f.name);
  return items.slice(0, max);
}
