/**
 * Gravité d'un problème : les cinq lignes du cockpit du 2026-11-09, et ce qui
 * doit rester urgent. Paquet seul.
 */
import { describe, expect, it } from 'vitest';
import { issueSeverity } from '../src/severity.ts';

describe('le cockpit du 2026-11-09', () => {
  it('un chargement interrompu : pour information, rien à corriger', () => {
    expect(issueSeverity({ errorType: 'unknown', message: 'AbortError: signal is aborted without reason', users: 2, occurrences: 2 }))
      .toEqual({ level: 'info', reason: 'aborted', actionable: false });
  });
  it('un doublon refusé par la base : refus attendu, pas d\'action', () => {
    // Le titre tel que l'écrit la capture d'un refus : table et opération connues.
    expect(issueSeverity({ errorType: 'database', code: '23505', message: 'insert widgets refusé (23505) : duplicate key value violates unique constraint "idx_widgets_sku"', users: 1, occurrences: 3, inputResources: ['widgets'] }))
      .toEqual({ level: 'info', reason: 'expected_refusal', actionable: false });
  });
  it('un droit de table manquant : à surveiller, et à corriger', () => {
    expect(issueSeverity({ errorType: 'permission_denied', code: '42501', message: 'permission denied for table product_images', users: 2, occurrences: 3 }))
      .toEqual({ level: 'watch', reason: 'access_denied', actionable: true });
  });
});

describe('ce qui reste urgent', () => {
  it('une régression, un écran d\'erreur, une fonction serveur en échec', () => {
    expect(issueSeverity({ errorType: 'javascript', message: 'x', regressed: true }).level).toBe('urgent');
    expect(issueSeverity({ errorType: 'render', message: 'x' }).reason).toBe('crash');
    expect(issueSeverity({ errorType: 'edge_function', message: 'x' }).reason).toBe('server_error');
  });
  it('une erreur qui touche beaucoup de monde', () => {
    expect(issueSeverity({ errorType: 'javascript', message: 'x', users: 3 }).reason).toBe('widespread');
    expect(issueSeverity({ errorType: 'javascript', message: 'x', users: 1, occurrences: 20 }).reason).toBe('widespread');
    expect(issueSeverity({ errorType: 'javascript', message: 'x', users: 2, occurrences: 19 }).reason).toBe('isolated');
    expect(issueSeverity({ errorType: 'permission_denied', code: '42501', message: 'x', users: 5 }).level).toBe('urgent');
  });
  it('sécurité et panne, ouvertes par Sentinel lui-même', () => {
    expect(issueSeverity({ fingerprint: 'guard_finding:I3:abc', message: 'x' }).reason).toBe('security');
    expect(issueSeverity({ fingerprint: 'uptime_down:site', message: 'x' }).reason).toBe('outage');
  });
  it('un refus attendu reste « pour information » même s\'il revient souvent', () => {
    expect(issueSeverity({ errorType: 'database', code: '23514', message: 'x', resource: 'notes', operation: 'update', inputResources: ['notes'], users: 10, regressed: true }).level).toBe('info');
    expect(issueSeverity({ errorType: 'database', code: 'P0001', message: 'PREORDER_LIMIT_REACHED:ABC', users: 4 }).level).toBe('info');
  });
  it('une vraie erreur de base n\'est pas confondue avec un refus attendu', () => {
    expect(issueSeverity({ errorType: 'database', code: '42703', message: 'column "x" does not exist' }).level).toBe('watch');
    expect(issueSeverity({ errorType: 'database', code: 'P0001', message: 'Erreur inattendue' }).level).toBe('watch');
  });
  it('un signalement se lit, un exercice ne demande rien', () => {
    expect(issueSeverity({ code: 'USER_REPORT', message: 'Signalement : x' })).toEqual({ level: 'watch', reason: 'user_report', actionable: true });
    expect(issueSeverity({ fingerprint: 'monitor_drill:x', message: 'x' }).actionable).toBe(false);
  });
});

/**
 * 2026-11-12 : un code SQL « attendu » n'est jamais bénin par lui-même. Il ne
 * l'est que sur une ÉCRITURE d'une table que l'hôte a déclarée de SAISIE ;
 * toute autre table — nouvelle comprise — reste alertable.
 */
describe('un code attendu ne suffit pas', () => {
  const dup = { errorType: 'database', code: '23505', message: 'duplicate key value violates unique constraint "x"', users: 1, occurrences: 1 };
  const input = ['widgets', 'notes'];
  it('sans table connue : à surveiller', () => {
    expect(issueSeverity({ ...dup, inputResources: input }).level).toBe('watch');
  });
  it('une table hors de la liste de saisie (nouvelle, ou sensible) : à surveiller', () => {
    expect(issueSeverity({ ...dup, resource: 'ledger', operation: 'insert', inputResources: input }).level).toBe('watch');
    expect(issueSeverity({ ...dup, message: 'insert payments refusé (23505) : x', inputResources: new Set(input) }).level).toBe('watch');
  });
  it('sans liste de saisie de l\'hôte : rien n\'est bénin', () => {
    expect(issueSeverity({ ...dup, resource: 'widgets', operation: 'insert' }).level).toBe('watch');
  });
  it('sur une lecture ou un appel de fonction : à surveiller', () => {
    expect(issueSeverity({ ...dup, resource: 'widgets', operation: 'select', inputResources: input }).level).toBe('watch');
    expect(issueSeverity({ ...dup, message: 'rpc widgets refusé (23505) : x', inputResources: input }).level).toBe('watch');
  });
  it('une écriture d\'une table de saisie : refus normal', () => {
    expect(issueSeverity({ ...dup, resource: 'widgets', operation: 'insert', inputResources: input }).level).toBe('info');
    expect(issueSeverity({ ...dup, message: 'update notes refusé (23505) : x', inputResources: new Set(input) }).level).toBe('info');
  });
  it('un code inconnu reste une erreur, même sur une table de saisie', () => {
    expect(issueSeverity({ ...dup, code: '40001', resource: 'widgets', operation: 'insert', inputResources: input }).level).toBe('watch');
  });
});
