/**
 * Jira, côté paquet : bâtir le ticket, l'envoyer, vérifier et lire le retour.
 * Aucun secret ici : l'hôte les passe, et `fetch` aussi.
 */
import type { IssueSeverity } from '../../severity.ts';
import { safeEqual, type AlertImpact, type AlertIssue, type ProviderResult } from './slack.ts';

const enc = new TextEncoder();

/** Document Atlassian (ADF) : des paragraphes de texte brut, rien d'autre. */
function adf(paragraphs: string[]): Record<string, unknown> {
  return {
    type: 'doc', version: 1,
    content: paragraphs.filter((p) => p.trim() !== '').map((p) => ({ type: 'paragraph', content: [{ type: 'text', text: p }] })),
  };
}

export interface JiraLabels {
  severity: Record<IssueSeverity, string>;
  impact: string;
  checkoutBlocked: string;
  link: string;
  prompt: string;
}

export const DEFAULT_JIRA_LABELS: JiraLabels = {
  severity: { urgent: 'Urgent', watch: 'À surveiller', info: 'Pour information' },
  impact: 'Impact',
  checkoutBlocked: 'Un client est bloqué au paiement.',
  link: 'Le problème dans Sentinel',
  prompt: 'Prompt de correction',
};

const PRIORITY: Record<IssueSeverity, string> = { urgent: 'High', watch: 'Medium', info: 'Low' };

/** Le corps de création : titre, gravité, impact, lien, prompt de correction. */
export function buildJiraIssue(args: {
  projectKey: string;
  issueType: string;
  severity: IssueSeverity;
  issue: AlertIssue;
  impact?: AlertImpact | null;
  link: string;
  prompt?: string | null;
  labels?: JiraLabels;
}): Record<string, unknown> {
  const L = args.labels ?? DEFAULT_JIRA_LABELS;
  const i = args.impact;
  const impact: string[] = [];
  if (i?.clients) impact.push(`clients : ${i.clients}`);
  if (i?.staff) impact.push(`membres : ${i.staff}`);
  if (i?.anonymous) impact.push(`visiteurs : ${i.anonymous}`);
  for (const p of i?.pending_orders ?? []) impact.push(`${p.count} × ${p.total.toFixed(2)} ${p.currency}`);
  const summary = `[${L.severity[args.severity]}] ${args.issue.title}`.replace(/[\r\n]+/g, ' ').slice(0, 250);
  return {
    fields: {
      project: { key: args.projectKey },
      issuetype: { name: args.issueType },
      summary,
      labels: ['sentinel', `sentinel-${args.severity}`],
      description: adf([
        `${L.severity[args.severity]} · ${args.issue.event_count ?? 0} occurrences`,
        i?.checkout_blocked ? L.checkoutBlocked : '',
        impact.length ? `${L.impact} : ${impact.join(' · ')}` : '',
        `${L.link} : ${args.link}`,
        args.prompt ? `${L.prompt} :\n${args.prompt.slice(0, 20_000)}` : '',
      ]),
    },
    // La priorité n'existe pas dans tous les schémas : elle se pose à part.
    _priority: PRIORITY[args.severity],
  };
}

export interface JiraCreated extends ProviderResult { key: string | null; url: string | null }

/** POST /rest/api/3/issue, en Basic (adresse du compte de service + jeton). */
export async function createJiraIssue(
  fetchFn: typeof fetch, baseUrl: string, email: string, apiToken: string, body: Record<string, unknown>,
): Promise<JiraCreated> {
  if (!/^https:\/\/[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net$/.test(baseUrl)) {
    return { ok: false, status: null, error: 'BAD_BASE_URL', rateLimited: false, key: null, url: null };
  }
  const { _priority: _p, ...payload } = body;
  try {
    const res = await fetchFn(`${baseUrl}/rest/api/3/issue`, {
      method: 'POST',
      headers: { Authorization: `Basic ${btoa(`${email}:${apiToken}`)}`, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.status === 429) return { ok: false, status: 429, error: 'RATE_LIMITED', rateLimited: true, key: null, url: null };
    const data = await res.json().catch(() => null) as { key?: string; errorMessages?: string[] } | null;
    if (!res.ok) {
      const msg = data?.errorMessages?.[0] ? `: ${String(data.errorMessages[0]).slice(0, 80)}` : '';
      return { ok: false, status: res.status, error: `HTTP_${res.status}${msg}`, rateLimited: false, key: null, url: null };
    }
    const key = typeof data?.key === 'string' && /^[A-Z][A-Z0-9]{1,9}-[0-9]{1,9}$/.test(data.key) ? data.key : null;
    if (!key) return { ok: false, status: res.status, error: 'NO_KEY', rateLimited: false, key: null, url: null };
    return { ok: true, status: res.status, error: null, rateLimited: false, key, url: `${baseUrl}/browse/${key}` };
  } catch (e) {
    return { ok: false, status: null, error: e instanceof Error ? e.message.slice(0, 100) : 'NETWORK', rateLimited: false, key: null, url: null };
  }
}

/** Webhook Jira signé : en-tête `X-Hub-Signature: sha256=<hex>` sur le corps brut. */
export async function verifyJiraSignature(secret: string, rawBody: string, header: string | null): Promise<'ok' | 'missing' | 'bad'> {
  if (!secret || !header) return 'missing';
  const m = /^sha256=([0-9a-f]{64})$/i.exec(header.trim());
  if (!m) return 'bad';
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(rawBody)));
  const hex = Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('');
  return safeEqual(hex, m[1].toLowerCase()) ? 'ok' : 'bad';
}

/**
 * Le retour : la clé du ticket et ce qui s'est passé. Fermé = catégorie
 * « done » atteinte ; réouvert = catégorie « done » quittée. Le reste : rien.
 */
export function parseJiraWebhook(rawBody: string): { key: string; event: 'closed' | 'reopened' } | null {
  let p: any;
  try { p = JSON.parse(rawBody); } catch { return null; }
  const key = p?.issue?.key;
  if (typeof key !== 'string' || !/^[A-Z][A-Z0-9]{1,9}-[0-9]{1,9}$/.test(key)) return null;
  const now = p?.issue?.fields?.status?.statusCategory?.key;
  const items: any[] = Array.isArray(p?.changelog?.items) ? p.changelog.items : [];
  const statusChanged = items.some((it) => it?.field === 'status' || it?.fieldId === 'status');
  if (!statusChanged) return null;
  if (now === 'done') return { key, event: 'closed' };
  if (now === 'new' || now === 'indeterminate') return { key, event: 'reopened' };
  return null;
}
