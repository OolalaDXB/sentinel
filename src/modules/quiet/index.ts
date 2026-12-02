/**
 * Module « quiet » (schéma modules/quiet/001) : le silence métier. La règle
 * qu'applique la base (`sentinel_quiet_eval`), recopiée pour l'écran et les
 * tests : jours PLEINS sans événement jusqu'à la veille, attendu = moyenne du
 * même jour de semaine sur les huit semaines d'avant (quatre au moins),
 * silence anormal quand l'attendu atteint 3 ; jamais avant quatre semaines
 * d'historique.
 */

export const QUIET_EXPECTED_THRESHOLD = 3;
export const QUIET_MIN_HISTORY_DAYS = 28;

export interface QuietVerdict { silentDays: number; expected: number; historyDays: number; quiet: boolean }

const iso = (d: Date) => d.toISOString().slice(0, 10);
const addDays = (d: Date, n: number) => new Date(d.getTime() + n * 86_400_000);

/** `counts` : {"jjjj-mm-jj": n} d'un signal ; `today` : le jour du contrôle (UTC, minuit). */
export function quietVerdict(counts: Record<string, number>, today: Date): QuietVerdict {
  const days = Object.entries(counts).filter(([, n]) => n > 0).map(([d]) => d).sort();
  if (days.length === 0) return { silentDays: 0, expected: 0, historyDays: 0, quiet: false };
  const first = new Date(`${days[0]}T00:00:00Z`);
  const historyDays = Math.round((today.getTime() - first.getTime()) / 86_400_000);
  if (historyDays < QUIET_MIN_HISTORY_DAYS) return { silentDays: 0, expected: 0, historyDays, quiet: false };
  let day = addDays(today, -1);
  let k = 0;
  let expected = 0;
  while (k < 56 && (counts[iso(day)] ?? 0) === 0 && day.getTime() >= first.getTime()) {
    let sum = 0;
    let weeks = 0;
    for (let w = 1; w <= 8; w++) {
      const back = addDays(day, -7 * w);
      if (back.getTime() < first.getTime()) break;
      sum += counts[iso(back)] ?? 0;
      weeks++;
    }
    expected += weeks >= 4 ? sum / weeks : 0;
    k++;
    day = addDays(day, -1);
  }
  expected = Math.round(expected * 100) / 100;
  return { silentDays: k, expected, historyDays, quiet: k > 0 && expected >= QUIET_EXPECTED_THRESHOLD };
}

export interface QuietSignalRow {
  signal: string; scope: string; quiet: boolean; silent_days: number; expected: number; since: string; checked_at: string;
}
export interface QuietStatus { enabled: boolean; signals: QuietSignalRow[] }
