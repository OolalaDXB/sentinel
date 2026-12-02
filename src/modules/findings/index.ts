/**
 * Module « findings » (schéma modules/findings/001) : les constats de données
 * de l'hôte deviennent des problèmes Sentinel. L'empreinte d'un constat,
 * recopiée de la base pour l'écran et les tests.
 */
export function findingFingerprint(source: string, key: string): string {
  return `finding:${source}:${key}`;
}

/** Un problème issu d'un constat de l'hôte ? */
export function isFinding(fingerprint: string | null | undefined): boolean {
  return !!fingerprint && fingerprint.startsWith('finding:');
}
