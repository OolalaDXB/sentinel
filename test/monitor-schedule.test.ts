import { describe, expect, it } from 'vitest';
import { evaluateMonitor } from '../src/modules/monitors/index.ts';

/** Module moniteurs, schéma 003 : l'échéance de l'hôte l'emporte sur la cadence apprise. */
describe('échéance tirée de l’horaire', () => {
  const base = { expectedEveryMinutes: 3512, toleranceMinutes: 1756, lastSuccessAt: new Date('2026-11-08T06:15:00Z'), lastFailureAt: null };
  const due = new Date('2026-11-09T07:15:00Z');

  it('la tâche du Souffleur : « ok » selon la cadence apprise, en retard selon l’horaire', () => {
    const now = new Date('2026-11-10T21:00:00Z');
    expect(evaluateMonitor(base, now)).toBe('ok');
    expect(evaluateMonitor({ ...base, dueAt: due }, now)).toBe('late');
  });
  it('avant l’échéance : ok ; sans preuve : inconnu', () => {
    const now = new Date('2026-11-09T07:00:00Z');
    expect(evaluateMonitor({ ...base, dueAt: due }, now)).toBe('ok');
    expect(evaluateMonitor({ ...base, lastSuccessAt: null, dueAt: due }, now)).toBe('unknown');
  });
  it('un échec reste un échec ; une cadence réglée à la main l’emporte', () => {
    const now = new Date('2026-11-10T21:00:00Z');
    expect(evaluateMonitor({ ...base, lastFailureAt: new Date('2026-11-08T07:00:00Z'), dueAt: due }, now)).toBe('failed');
    expect(evaluateMonitor({ ...base, dueAt: due, manual: true }, now)).toBe('ok');
  });
});
