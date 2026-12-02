/**
 * Une requête interrompue (changement de page, onglet mis en veille) n'est
 * pas un problème : le SDK ne l'envoie pas. Une vraie erreur part toujours.
 */
import { describe, expect, it } from 'vitest';
import { createSentinel } from '../src/browser.ts';
import { isAborted } from '../src/normalize.ts';

const make = () => {
  const sent: unknown[] = [];
  const s = createSentinel({ endpoint: 'https://x.test', transport: (e) => { sent.push(e); }, random: () => 0 });
  return { s, sent };
};

describe('requêtes interrompues', () => {
  it('reconnues sous leurs formes réelles', () => {
    expect(isAborted('AbortError', 'signal is aborted without reason')).toBe(true);
    expect(isAborted(null, 'AbortError: signal is aborted without reason')).toBe(true);
    expect(isAborted('Error', 'The user aborted a request.')).toBe(true);
    expect(isAborted('Error', 'The operation was aborted.')).toBe(true);
    expect(isAborted('TypeError', 'Cannot read properties of undefined')).toBe(false);
    expect(isAborted('Error', 'permission denied for table product_images')).toBe(false);
  });
  it('ne partent pas ; une vraie erreur part', async () => {
    const { s, sent } = make();
    const abort = new Error('signal is aborted without reason');
    abort.name = 'AbortError';
    expect(s.captureException(abort)).toBeNull();
    expect(s.captureException({ message: 'AbortError: signal is aborted without reason' })).toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(sent).toHaveLength(0);
    expect(s.captureException(new TypeError('x is undefined'))).not.toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(sent).toHaveLength(1);
  });
});
