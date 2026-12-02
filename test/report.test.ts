/**
 * Module « report » : la mémoire de la console, ce qui part, ce que le
 * serveur accepte. Paquet seul.
 */
import { describe, expect, it, vi } from 'vitest';
import { buildUserReport, consoleArgText, createConsoleBuffer, parseUserReport, REPORT_LIMITS } from '../src/modules/report/index.ts';

const fixedNow = () => new Date('2026-11-08T10:00:00.000Z');
const fakeConsole = () => {
  const calls: unknown[][] = [];
  const c = {
    error: vi.fn((...a: unknown[]) => { calls.push(a); }),
    warn: vi.fn((...a: unknown[]) => { calls.push(a); }),
    info: vi.fn((...a: unknown[]) => { calls.push(a); }),
    log: vi.fn((...a: unknown[]) => { calls.push(a); }),
  };
  return { c, calls };
};

describe('mémoire de la console', () => {
  it('appelle TOUJOURS la console d\'origine, avec les mêmes arguments', () => {
    const { c, calls } = fakeConsole();
    const err = c.error;
    createConsoleBuffer(c, { now: fixedNow });
    const obj = { a: 1 };
    c.error('échec', obj);
    expect(err).toHaveBeenCalledWith('échec', obj);
    expect(calls).toEqual([['échec', obj]]);
  });

  it('masque À L\'AJOUT : e-mail, jeton, clé', () => {
    const { c } = fakeConsole();
    const buf = createConsoleBuffer(c, { now: fixedNow });
    c.warn('client jean.dupont@example.com', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop');
    const [line] = buf.lines();
    expect(line.level).toBe('warn');
    expect(line.text).not.toMatch(/jean\.dupont@example\.com/);
    expect(line.text).not.toMatch(/eyJhbGciOiJIUzI1NiJ9\.eyJ/);
  });

  it('garde les N dernières lignes, chacune tronquée', () => {
    const { c } = fakeConsole();
    const buf = createConsoleBuffer(c, { now: fixedNow, max: 3, maxLength: 10 });
    for (let i = 0; i < 5; i++) c.log(`ligne-${i} ${'mot '.repeat(20)}`);
    const lines = buf.lines();
    expect(lines).toHaveLength(3);
    expect(lines[0].text.startsWith('ligne-2')).toBe(true);
    expect(lines.every((l) => l.text.length <= 10)).toBe(true);
  });

  it('ne lève jamais : objet circulaire, erreur, valeur illisible', () => {
    const { c } = fakeConsole();
    const buf = createConsoleBuffer(c, { now: fixedNow });
    const loop: Record<string, unknown> = {};
    loop.self = loop;
    const hostile = { toJSON() { throw new Error('non'); } };
    expect(() => c.error(loop, new TypeError('x est indéfini'), hostile)).not.toThrow();
    expect(buf.lines()[0].text).toContain('TypeError: x est indéfini');
    expect(consoleArgText(hostile)).toBe('[illisible]');
  });

  it('une ligne écrite PENDANT l\'enregistrement n\'est pas gardée (pas de boucle)', () => {
    const { c } = fakeConsole();
    const buf = createConsoleBuffer(c, { now: fixedNow });
    const sneaky = { toJSON() { c.log('dedans'); return 'dehors'; } };
    c.info(sneaky);
    expect(buf.lines().map((l) => l.text)).toEqual(['"dehors"']);
  });

  it('se débranche : la console d\'origine revient', () => {
    const { c } = fakeConsole();
    const original = c.log;
    const buf = createConsoleBuffer(c, { now: fixedNow });
    expect(c.log).not.toBe(original);
    buf.uninstall();
    expect(c.log).toBe(original);
  });
});

describe('ce qui part', () => {
  const base = {
    message: '  Rien ne marche  ', consoleLines: [{ at: '2026-11-08T10:00:00.000Z', level: 'error' as const, text: 'boom' }],
    breadcrumbs: [], url: 'https://exemple.test/t/a/page?token=abc#frag', surface: 'erp' as const,
  };
  it('sans la case, AUCUNE ligne de console', () => {
    expect(buildUserReport({ ...base, includeConsole: false }).console).toEqual([]);
    expect(buildUserReport({ ...base, includeConsole: true }).console).toHaveLength(1);
  });
  it('adresse sans requête ni fragment, texte rogné', () => {
    const r = buildUserReport({ ...base, includeConsole: false });
    expect(r.url).toBe('https://exemple.test/t/a/page');
    expect(r.message).toBe('Rien ne marche');
    expect(r.type).toBe('report');
  });
});

describe('ce que le serveur accepte', () => {
  const ok = { type: 'report', message: 'Bug', release: 'abc', surface: 'portal', url: 'https://e.test/a?b=1', claimed_tenant: null, breadcrumbs: [], console: [] };
  it('forme refusée en bloc', () => {
    expect(parseUserReport({ ...ok, type: 'feedback' })).toEqual({ error: 'INVALID' });
    expect(parseUserReport({ ...ok, message: '   ' })).toEqual({ error: 'INVALID' });
    expect(parseUserReport({ ...ok, release: 'rm -rf /' })).toEqual({ error: 'INVALID' });
    expect(parseUserReport({ ...ok, console: 'texte' })).toEqual({ error: 'INVALID' });
  });
  it('rien n\'est cru : texte remasqué, lignes mal formées écartées, plafonds', () => {
    const r = parseUserReport({
      ...ok,
      message: 'écrire à paul@example.com',
      surface: 'inconnue',
      claimed_tenant: 'pas-un-uuid',
      console: [
        { at: '2026-11-08T10:00:00.000Z', level: 'error', text: 'clé paul@example.com' },
        { at: 'hier', level: 'error', text: 'date fausse' },
        { at: '2026-11-08T10:00:00.000Z', level: 'debug', text: 'niveau inconnu' },
        ...Array.from({ length: 40 }, () => ({ at: '2026-11-08T10:00:00.000Z', level: 'log', text: 'y'.repeat(900) })),
      ],
    });
    if ('error' in r) throw new Error('refusé');
    expect(r.message).not.toMatch(/paul@example\.com/);
    expect(r.surface).toBe('unknown');
    expect(r.claimed_tenant).toBeNull();
    expect(r.url).toBe('https://e.test/a');
    expect(r.console.length).toBeLessThanOrEqual(REPORT_LIMITS.consoleLines);
    expect(r.console.every((l) => l.text.length <= REPORT_LIMITS.lineLength && !/paul@/.test(l.text))).toBe(true);
    expect(r.console.some((l) => l.text === 'date fausse' || l.text === 'niveau inconnu')).toBe(false);
  });
});

describe('pièces jointes (schéma 002)', () => {
  const ok = { type: 'report', message: 'Bug', release: 'abc', surface: 'erp', url: null, claimed_tenant: null, breadcrumbs: [], console: [] };
  it('des références opaques, 3 au plus, sans « .. » ni barre initiale', () => {
    const r = parseUserReport({ ...ok, attachments: ['u/a.png', 'u/a.png', 'u/b.pdf'] });
    if ('error' in r) throw new Error('refusé');
    expect(r.attachments).toEqual(['u/a.png', 'u/b.pdf']);
    expect(parseUserReport({ ...ok, attachments: ['a', 'b', 'c', 'd'] })).toEqual({ error: 'INVALID' });
    expect(parseUserReport({ ...ok, attachments: ['u/../x.png'] })).toEqual({ error: 'INVALID' });
    expect(parseUserReport({ ...ok, attachments: ['/etc/passwd'] })).toEqual({ error: 'INVALID' });
    expect(parseUserReport({ ...ok, attachments: [42] })).toEqual({ error: 'INVALID' });
    expect(parseUserReport({ ...ok, attachments: 'u/a.png' })).toEqual({ error: 'INVALID' });
  });
  it('sans pièce jointe : une liste vide, jamais absente', () => {
    const r = parseUserReport(ok);
    if ('error' in r) throw new Error('refusé');
    expect(r.attachments).toEqual([]);
    expect(buildUserReport({ message: 'x', includeConsole: false, consoleLines: [], breadcrumbs: [] }).attachments).toEqual([]);
    expect(buildUserReport({ message: 'x', includeConsole: false, consoleLines: [], breadcrumbs: [], attachments: ['u/a.png', '../x', 'b', 'c', 'd'] }).attachments)
      .toEqual(['u/a.png', 'b', 'c']);
  });
});
