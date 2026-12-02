/**
 * The package installs into any host: nothing of a host inside it.
 *
 * - every import is relative to the package (or vitest, for the tests);
 * - every host hook the SQL calls is declared in the README's host contract;
 * - sql/INSTALL_ORDER lists every schema file exactly once.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const root = join(import.meta.dirname, '..');
const walk = (dir: string): string[] =>
  readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });

const tsFiles = [...walk(join(root, 'src')), ...walk(join(root, 'test'))].filter((f) => f.endsWith('.ts'));
const sqlFiles = walk(join(root, 'sql')).filter((f) => f.endsWith('.sql') && !f.includes('/tests/'));

describe('self-contained', () => {
  it('imports nothing outside the package', () => {
    const outside: string[] = [];
    for (const f of tsFiles) {
      const src = readFileSync(f, 'utf8');
      for (const m of src.matchAll(/(?:^|\n)\s*(?:import|export)[^'"\n;]*?from\s*['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)/g)) {
        const spec = m[1] ?? m[2];
        if (spec === 'vitest' || spec.startsWith('node:')) continue;
        if (!spec.startsWith('.')) { outside.push(`${relative(root, f)} → ${spec}`); continue; }
        const target = join(f, '..', spec);
        if (relative(root, target).startsWith('..')) outside.push(`${relative(root, f)} → ${spec}`);
      }
    }
    expect(outside).toEqual([]);
  });

  it('every host hook the schema calls is declared in the README', () => {
    const readme = readFileSync(join(root, 'README.md'), 'utf8');
    const used = new Set(sqlFiles.flatMap((f) => [...readFileSync(f, 'utf8').matchAll(/public\.(sentinel_host_[a-z_]+)/g)].map((m) => m[1])));
    expect(used.size).toBeGreaterThan(3);
    expect([...used].filter((h) => !readme.includes(`public.${h}(`))).toEqual([]);
  });

  it('INSTALL_ORDER lists every schema file once', () => {
    const listed = readFileSync(join(root, 'sql', 'INSTALL_ORDER'), 'utf8').split('\n').map((l) => l.trim()).filter(Boolean);
    expect(new Set(listed).size).toBe(listed.length);
    expect([...listed].sort()).toEqual(sqlFiles.map((f) => relative(join(root, 'sql'), f)).sort());
  });
});
