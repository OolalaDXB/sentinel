/**
 * « Script error. » sans pile : le navigateur MASQUE l'erreur d'un script d'une
 * autre origine (extension, script tiers). Rien à lire, rien à corriger chez
 * l'hôte : le SDK ne l'envoie pas (8b15f9e0, trois fois en quatre minutes le
 * 2026-11-27, sur l'accueil d'un hôte, aucune pile). Une erreur qui porte une
 * pile, ou un autre message, part toujours.
 */
import { describe, expect, it } from 'vitest';
import { createSentinel } from '../src/browser.ts';
import { isOpaqueScriptError } from '../src/normalize.ts';

const make = () => {
  const sent: unknown[] = [];
  const s = createSentinel({ endpoint: 'https://x.test', transport: (e) => { sent.push(e); }, random: () => 0 });
  return { s, sent };
};
const flush = () => new Promise((r) => setTimeout(r, 0));

describe('erreur opaque d’un script d’une autre origine', () => {
  it('reconnue sous ses formes réelles, et seulement sans pile', () => {
    expect(isOpaqueScriptError('Script error.', null)).toBe(true);
    expect(isOpaqueScriptError('Script error', null)).toBe(true);
    expect(isOpaqueScriptError('  script error.  ', '')).toBe(true);
    expect(isOpaqueScriptError('Script error.', 'at foo (app.js:1:2)')).toBe(false);
    expect(isOpaqueScriptError('Script error in checkout', null)).toBe(false);
    expect(isOpaqueScriptError('TypeError: x is undefined', null)).toBe(false);
  });

  it('ne part pas ; une erreur avec pile, ou une autre, part', async () => {
    const { s, sent } = make();
    expect(s.captureException('Script error.')).toBeNull();
    expect(s.captureException({ message: 'Script error.' })).toBeNull();
    await flush();
    expect(sent).toHaveLength(0);
    const withStack = new Error('Script error.');
    withStack.stack = 'Error: Script error.\n    at render (https://app.example/assets/index.js:1:2)';
    expect(s.captureException(withStack)).not.toBeNull();
    expect(s.captureException(new TypeError('x is undefined'))).not.toBeNull();
    await flush();
    expect(sent).toHaveLength(2);
  });
});
