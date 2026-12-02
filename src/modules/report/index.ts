/**
 * Module « report » (schéma modules/report/001) : un utilisateur SIGNALE un
 * défaut lui-même, en texte libre, avec — s'il le coche — le journal
 * technique de son onglet, MASQUÉ.
 *
 * - `createConsoleBuffer` garde les dernières lignes de la console (erreur,
 *   avertissement, info, journal), nettoyées À L'AJOUT (e-mails, jetons,
 *   clés, paramètres secrets) et tronquées ; il ne lève jamais et ne change
 *   rien à ce que la console affiche.
 * - `buildUserReport` assemble ce qui part ; rien n'est joint sans la case.
 * - `parseUserReport` est la lecture du SERVEUR : rien n'est cru, tout est
 *   renettoyé et replafonné. La base revérifie encore (`sentinel_report_submit`).
 * - Pièces jointes (schéma modules/report/002) : le paquet ne transporte que
 *   des RÉFÉRENCES opaques (`attachments`, 3 au plus). Où le fichier est
 *   rangé, qui l'a déposé, depuis quand : c'est l'HÔTE qui le vérifie
 *   (`sentinel_host_report_attachments`) ; sans crochet, rien n'est joint.
 *
 * Le module ne connaît ni l'hôte ni son métier.
 */
import { scrubText, scrubUrl } from '../../scrub.ts';
import { SENTINEL_LIMITS, SENTINEL_SURFACES, type SentinelBreadcrumb, type SentinelSurface } from '../../types.ts';

export const REPORT_LIMITS = {
  message: 1000,
  consoleLines: 30,
  lineLength: 300,
  breadcrumbs: SENTINEL_LIMITS.breadcrumbs,
  bodyBytes: 24 * 1024,
  attachments: 3,
  attachmentRefLength: 200,
} as const;

/** Une référence de pièce jointe : chemin relatif, sans « .. » ni barre initiale. */
export const ATTACHMENT_REF = /^[A-Za-z0-9][A-Za-z0-9/_.-]{0,199}$/;

export function isAttachmentRef(value: unknown): value is string {
  return typeof value === 'string' && ATTACHMENT_REF.test(value) && !value.includes('..') && !value.includes('//');
}

export type ConsoleLevel = 'error' | 'warn' | 'info' | 'log';
export const CONSOLE_LEVELS: readonly ConsoleLevel[] = ['error', 'warn', 'info', 'log'];

export interface ConsoleLine {
  at: string;
  level: ConsoleLevel;
  text: string;
}

type ConsoleLike = Partial<Record<ConsoleLevel, (...args: unknown[]) => void>>;

/** Une valeur de la console en texte, sans jamais lever (objet circulaire compris). */
export function consoleArgText(value: unknown): string {
  try {
    if (typeof value === 'string') return value;
    if (value instanceof Error) return `${value.name}: ${value.message}`;
    if (value === undefined) return 'undefined';
    if (typeof value === 'function') return '[function]';
    if (value !== null && typeof value === 'object') {
      const seen = new WeakSet<object>();
      const json = JSON.stringify(value, (_k, v) => {
        if (v !== null && typeof v === 'object') {
          if (seen.has(v)) return '[circulaire]';
          seen.add(v);
        }
        return v;
      });
      return json ?? String(value);
    }
    return String(value);
  } catch {
    return '[illisible]';
  }
}

export interface ConsoleBuffer {
  lines(): ConsoleLine[];
  /** Rend la console d'origine. */
  uninstall(): void;
}

/**
 * Enveloppe les méthodes de `target` : l'original est TOUJOURS appelé, avec
 * les mêmes arguments ; une ligne écrite pendant l'enregistrement (récursion)
 * n'est pas gardée.
 */
export function createConsoleBuffer(
  target: ConsoleLike,
  options: { max?: number; maxLength?: number; now?: () => Date } = {},
): ConsoleBuffer {
  const max = options.max ?? REPORT_LIMITS.consoleLines;
  const maxLength = options.maxLength ?? REPORT_LIMITS.lineLength;
  const now = options.now ?? (() => new Date());
  const items: ConsoleLine[] = [];
  const originals = new Map<ConsoleLevel, (...args: unknown[]) => void>();
  let busy = false;

  for (const level of CONSOLE_LEVELS) {
    const original = target[level];
    if (typeof original !== 'function') continue;
    originals.set(level, original);
    target[level] = function (this: unknown, ...args: unknown[]) {
      if (!busy) {
        busy = true;
        try {
          const text = scrubText(args.map(consoleArgText).join(' '), maxLength);
          items.push({ at: now().toISOString(), level, text });
          if (items.length > max) items.splice(0, items.length - max);
        } catch { /* jamais bloquant */ } finally {
          busy = false;
        }
      }
      return original.apply(this, args);
    };
  }

  return {
    lines: () => items.map((l) => ({ ...l })),
    uninstall() {
      for (const [level, original] of originals) target[level] = original;
      originals.clear();
    },
  };
}

/** Ce que le navigateur envoie. */
export interface UserReportBody {
  type: 'report';
  message: string;
  release: string | null;
  surface: SentinelSurface;
  url: string | null;
  claimed_tenant: string | null;
  breadcrumbs: SentinelBreadcrumb[];
  /** Vide si la personne n'a pas coché la case. */
  console: ConsoleLine[];
  /** Références des pièces jointes déjà déposées chez l'hôte ; vide sinon. */
  attachments: string[];
}

export function buildUserReport(input: {
  message: string;
  includeConsole: boolean;
  consoleLines: ConsoleLine[];
  breadcrumbs: SentinelBreadcrumb[];
  release?: string | null;
  surface?: SentinelSurface;
  url?: string | null;
  claimedTenant?: string | null;
  attachments?: string[];
}): UserReportBody {
  return {
    type: 'report',
    message: scrubText(input.message.trim(), REPORT_LIMITS.message),
    release: input.release ?? null,
    surface: input.surface && SENTINEL_SURFACES.includes(input.surface) ? input.surface : 'unknown',
    url: scrubUrl(input.url ?? null),
    claimed_tenant: input.claimedTenant ?? null,
    breadcrumbs: input.breadcrumbs.slice(-REPORT_LIMITS.breadcrumbs),
    console: input.includeConsole ? input.consoleLines.slice(-REPORT_LIMITS.consoleLines) : [],
    attachments: (input.attachments ?? []).filter(isAttachmentRef).slice(0, REPORT_LIMITS.attachments),
  };
}

/** Lu par le serveur : forme refusée en bloc, chaque texte renettoyé. */
export type UserReport = Omit<UserReportBody, 'type'>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BREADCRUMB_CATEGORIES = ['navigation', 'query', 'action', 'log'] as const;

function cleanAt(value: unknown): string | null {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(value)) return null;
  return Number.isNaN(Date.parse(value)) ? null : value;
}

export function parseUserReport(b: Record<string, unknown>): UserReport | { error: 'INVALID' } {
  if (b.type !== 'report' || typeof b.message !== 'string') return { error: 'INVALID' };
  const message = scrubText(b.message.trim(), REPORT_LIMITS.message);
  if (!message) return { error: 'INVALID' };
  const release = b.release == null ? null : String(b.release);
  if (release !== null && !/^[0-9A-Za-z._-]{1,64}$/.test(release)) return { error: 'INVALID' };
  const surface = SENTINEL_SURFACES.includes(b.surface as SentinelSurface) ? (b.surface as SentinelSurface) : 'unknown';
  const claimed = typeof b.claimed_tenant === 'string' && UUID.test(b.claimed_tenant) ? b.claimed_tenant.toLowerCase() : null;
  if (b.breadcrumbs != null && !Array.isArray(b.breadcrumbs)) return { error: 'INVALID' };
  if (b.console != null && !Array.isArray(b.console)) return { error: 'INVALID' };
  if (b.attachments != null && !Array.isArray(b.attachments)) return { error: 'INVALID' };
  const attachments = (b.attachments as unknown[] | undefined) ?? [];
  if (attachments.length > REPORT_LIMITS.attachments || !attachments.every(isAttachmentRef)) return { error: 'INVALID' };

  const breadcrumbs: SentinelBreadcrumb[] = [];
  for (const raw of ((b.breadcrumbs as unknown[]) ?? []).slice(-REPORT_LIMITS.breadcrumbs)) {
    const c = raw as Record<string, unknown> | null;
    const at = cleanAt(c?.at);
    const category = BREADCRUMB_CATEGORIES.find((k) => k === c?.category);
    if (!at || !category || typeof c?.message !== 'string') continue;
    const text = category === 'navigation'
      ? scrubUrl(c.message, SENTINEL_LIMITS.breadcrumbMessage) ?? ''
      : scrubText(c.message, SENTINEL_LIMITS.breadcrumbMessage);
    breadcrumbs.push({ at, category, message: text });
  }
  const consoleLines: ConsoleLine[] = [];
  for (const raw of ((b.console as unknown[]) ?? []).slice(-REPORT_LIMITS.consoleLines)) {
    const c = raw as Record<string, unknown> | null;
    const at = cleanAt(c?.at);
    const level = CONSOLE_LEVELS.find((k) => k === c?.level);
    if (!at || !level || typeof c?.text !== 'string') continue;
    consoleLines.push({ at, level, text: scrubText(c.text, REPORT_LIMITS.lineLength) });
  }
  return {
    message,
    release,
    surface,
    url: typeof b.url === 'string' ? scrubUrl(b.url) : null,
    claimed_tenant: claimed,
    breadcrumbs,
    console: consoleLines,
    attachments: [...new Set(attachments as string[])],
  };
}
