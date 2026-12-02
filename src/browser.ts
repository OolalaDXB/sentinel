/**
 * SDK navigateur : écoute globale (erreurs, promesses rejetées), capture
 * manuelle, fil d'actions, et envoi PRUDENT.
 *
 * - Ne lève jamais : une panne de Sentinel ne casse pas l'application.
 * - Ne répète pas : la même empreinte n'est envoyée qu'une fois par minute.
 * - Ne noie pas le serveur : 10 événements par minute au plus, par onglet.
 * - Les fragments périmés après une mise en ligne sont du BRUIT, pas un
 *   incident : l'hôte recharge déjà la page.
 */
import { BreadcrumbTrail } from './breadcrumbs.ts';
import { dataFailureError, type DataFailureInput } from './data.ts';
import { buildEvent } from './event.ts';
import { isAborted, isOpaqueScriptError, isStaleChunk, normalizeError } from './normalize.ts';
import type { SentinelBreadcrumb, SentinelDataFailure, SentinelEvent, SentinelSurface } from './types.ts';

export interface SentinelOptions {
  endpoint: string;
  release?: string | null;
  environment?: string;
  /** Lu à chaque capture : surface, boutique prétendue, contexte. */
  scope?: () => { surface?: SentinelSurface; claimedTenant?: string | null; context?: Record<string, unknown> };
  /** En-têtes ajoutés à l'envoi (jeton de session, clé publique). Peut être asynchrone. */
  headers?: () => Record<string, string> | Promise<Record<string, string>>;
  /** 0 à 1 ; 1 par défaut. */
  sampleRate?: number;
  maxPerMinute?: number;
  dedupeMs?: number;
  /** Erreurs à ignorer, par message. */
  ignore?: RegExp[];
  /**
   * Appelé (sans jamais lever) quand une erreur NON attrapée remonte à
   * l'écoute globale : l'hôte y marque la session « plantée ».
   */
  onUnhandled?: () => void;
  /** Remplace l'envoi (tests). */
  transport?: (event: SentinelEvent, headers: Record<string, string>) => Promise<void> | void;
  /**
   * Corrélation des deux chemins d'un même refus (2026-11-12). Quand l'hôte
   * observe aussi les réponses de la base (`captureDataFailure`), l'erreur que
   * l'écran reçoit pour la MÊME réponse arrivait en second événement, sous une
   * autre empreinte : deux problèmes, deux alertes. Une erreur de base (code
   * SQL ou PostgREST) attend ici, au plus `correlateMs`, le refus observé qui
   * porte EXACTEMENT le même code, message et indice ; trouvé, elle s'y
   * rattache (rien n'est envoyé), chaque refus n'absorbant qu'UNE erreur ;
   * sinon elle part comme avant — rien ne se perd. 0 (défaut) : coupé.
   */
  correlateMs?: number;
  /** Planificateur des attentes (tests). */
  setTimer?: (fn: () => void, ms: number) => unknown;
  now?: () => number;
  random?: () => number;
}

export interface Sentinel {
  captureException(error: unknown, extra?: { context?: Record<string, unknown>; render?: boolean }): SentinelEvent | null;
  /**
   * Un refus de données que personne ne lit (schéma 005). Même dédoublonnage
   * et même débit qu'une exception ; ne lève jamais.
   */
  captureDataFailure(input: DataFailureInput): SentinelEvent | null;
  addBreadcrumb(category: 'navigation' | 'query' | 'action' | 'log', message: string): void;
  /** Le fil d'actions tel qu'il partirait avec un événement (copie, déjà nettoyée). */
  breadcrumbs(): SentinelBreadcrumb[];
  /** Branche l'écoute globale ; rend la fonction qui la débranche. */
  install(target: Pick<Window, 'addEventListener' | 'removeEventListener' | 'location'>): () => void;
}

/** Identifiant v4 ; `crypto.randomUUID` quand il existe, sinon tiré au hasard. */
export function randomId(random: () => number = Math.random): string {
  try {
    const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
    if (c?.randomUUID) return c.randomUUID();
  } catch { /* repli ci-dessous */ }
  const h = Array.from({ length: 32 }, () => Math.floor(random() * 16).toString(16));
  h[12] = '4';
  h[16] = ((parseInt(h[16], 16) & 0x3) | 0x8).toString(16);
  const s = h.join('');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20)}`;
}

export function createSentinel(options: SentinelOptions): Sentinel {
  const now = options.now ?? (() => Date.now());
  const random = options.random ?? Math.random;
  const maxPerMinute = options.maxPerMinute ?? 10;
  const dedupeMs = options.dedupeMs ?? 60_000;
  const trail = new BreadcrumbTrail(20, () => new Date(now()));
  const lastSent = new Map<string, number>();
  let windowStart = 0;
  let windowCount = 0;
  let currentUrl: string | null = null;
  const correlateMs = Math.max(0, options.correlateMs ?? 0);
  const setTimer = options.setTimer ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
  /** Refus observés récents, chacun absorbant au plus une erreur de l'écran. */
  const observed: Array<{ key: string; at: number; used: boolean; delivered: Promise<boolean> }> = [];
  const correlationKey = (code: unknown, message: unknown, hint: unknown) =>
    `${String(code ?? '')}\u0000${String(message ?? '')}\u0000${String(hint ?? '')}`;
  const takeObserved = (key: string, t: number) => {
    for (let i = observed.length - 1; i >= 0; i--) {
      if (now() - observed[i].at > correlateMs * 3) observed.splice(i, 1);
    }
    const hit = observed.find((o) => !o.used && o.key === key && Math.abs(t - o.at) <= correlateMs);
    if (hit) hit.used = true;
    return hit ?? null;
  };
  /** Une erreur rendue par la base : un code SQLSTATE ou PostgREST, et pas une exception JavaScript. */
  const fromDatabase = (error: unknown): { key: string } | null => {
    if (!error || typeof error !== 'object') return null;
    const e = error as { code?: unknown; message?: unknown; hint?: unknown };
    const code = typeof e.code === 'string' ? e.code : '';
    if (!/^(?:[0-9A-Z]{5}|PGRST\d{3})$/.test(code)) return null;
    return { key: correlationKey(code, e.message, e.hint) };
  };

  /** Vrai si l'événement est ARRIVÉ (réponse 2xx, ou transport sans erreur). */
  const send = async (event: SentinelEvent): Promise<boolean> => {
    try {
      const headers = { 'Content-Type': 'application/json', ...((await options.headers?.()) ?? {}) };
      if (options.transport) { await options.transport(event, headers); return true; }
      const r = await fetch(options.endpoint, { method: 'POST', headers, body: JSON.stringify(event), keepalive: true });
      return r.ok;
    } catch {
      // Une erreur d'envoi ne se capture pas : elle bouclerait.
      return false;
    }
  };
  /** L'envoi du dernier événement accepté par `capture` (corrélation). */
  let lastDelivery: Promise<boolean> | null = null;

  const capture = (error: unknown, extra?: { context?: Record<string, unknown>; render?: boolean; data?: SentinelDataFailure }) => {
    try {
      const n = normalizeError(error);
      if (isStaleChunk(n.message)) return null;
      if (isAborted(n.name, n.message)) return null;
      if (isOpaqueScriptError(n.message, n.stack)) return null;
      if ((options.ignore ?? []).some((rx) => rx.test(n.message))) return null;
      if (random() >= (options.sampleRate ?? 1)) return null;
      const scope = options.scope?.() ?? {};
      const event = buildEvent({
        error,
        release: options.release,
        environment: options.environment,
        surface: scope.surface,
        url: currentUrl,
        claimedTenant: scope.claimedTenant,
        breadcrumbs: trail.list(),
        // Un identifiant tiré ICI, sans lien avec la personne : il permet de
        // rattacher un retour utilisateur à CET événement (schéma 006).
        context: { ...(scope.context ?? {}), ...(extra?.context ?? {}), client_event_id: randomId(random) },
        now: new Date(now()),
        render: extra?.render,
        data: extra?.data,
      });
      const t = now();
      const prev = lastSent.get(event.fingerprint);
      if (prev !== undefined && t - prev < dedupeMs) return null;
      if (t - windowStart >= 60_000) { windowStart = t; windowCount = 0; }
      if (windowCount >= maxPerMinute) return null;
      windowCount += 1;
      lastSent.set(event.fingerprint, t);
      lastDelivery = send(event);
      return event;
    } catch {
      return null;
    }
  };

  const captureException: Sentinel['captureException'] = (error, extra) => {
    const db = correlateMs > 0 && !extra?.render ? fromDatabase(error) : null;
    if (!db) return capture(error, extra);
    // Le refus est peut-être déjà observé, sinon il le sera dans l'instant (les
    // deux lisent la même réponse, dans un ordre qui n'est pas garanti). On
    // décide à la fin de la fenêtre, sans rien bloquer : l'erreur n'est
    // écartée que si le refus observé est bien ARRIVÉ ; un envoi en échec la
    // laisse partir en repli.
    const caughtAt = now();
    setTimer(() => {
      try {
        // La fenêtre se compte depuis l'erreur de l'écran, pas depuis la fin de l'attente.
        const hit = takeObserved(db.key, caughtAt);
        if (!hit) { capture(error, extra); return; }
        void hit.delivered.then((ok) => { if (!ok) capture(error, extra); }, () => { capture(error, extra); });
      } catch { /* jamais bloquant */ }
    }, correlateMs);
    return null;
  };

  const captureDataFailure: Sentinel['captureDataFailure'] = (input) => {
    try {
      const built = dataFailureError(input);
      if (!built) return null;
      lastDelivery = null;
      const event = capture(built.error, { data: built.data });
      if (correlateMs > 0) {
        // Regroupé avec un envoi récent de la même empreinte (rien de neuf à
        // envoyer) : le problème existe déjà, l'erreur de l'écran est couverte.
        const delivered = event ? (lastDelivery ?? Promise.resolve(false)) : Promise.resolve(true);
        observed.push({ key: correlationKey(input.code, input.message, input.hint), at: now(), used: false, delivered });
      }
      return event;
    } catch {
      return null;
    }
  };

  return {
    captureException,
    captureDataFailure,
    addBreadcrumb(category, message) {
      trail.add(category, message);
    },
    breadcrumbs: () => trail.list(),
    install(target) {
      currentUrl = target.location?.href ?? null;
      const unhandled = () => { try { options.onUnhandled?.(); } catch { /* jamais bloquant */ } };
      const onError = (e: Event) => {
        const ev = e as ErrorEvent;
        captureException(ev.error ?? ev.message ?? 'Erreur JavaScript');
        unhandled();
      };
      const onRejection = (e: Event) => {
        captureException((e as PromiseRejectionEvent).reason ?? 'Promesse rejetée sans raison');
        unhandled();
      };
      const onNavigate = () => {
        currentUrl = target.location?.href ?? null;
        trail.add('navigation', currentUrl ?? '');
      };
      target.addEventListener('error', onError);
      target.addEventListener('unhandledrejection', onRejection);
      target.addEventListener('popstate', onNavigate);
      target.addEventListener('sentinel:navigate', onNavigate);
      return () => {
        target.removeEventListener('error', onError);
        target.removeEventListener('unhandledrejection', onRejection);
        target.removeEventListener('popstate', onNavigate);
        target.removeEventListener('sentinel:navigate', onNavigate);
      };
    },
  };
}
