/**
 * Slack, côté paquet : vérifier une requête, bâtir un message, lire un clic.
 * Aucun secret ici : l'hôte les passe en argument, et `fetch` aussi (les
 * bancs le simulent). Rien ne part tant que la base ne dit pas « prête ».
 */
import type { IssueSeverity } from '../../severity.ts';

const enc = new TextEncoder();

async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
  return Array.from(sig, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Comparaison à temps constant de deux chaînes. */
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export type SignatureVerdict = 'ok' | 'missing' | 'stale' | 'bad';

/**
 * Signature de Slack : `v0=` + HMAC-SHA256 de `v0:<horodatage>:<corps brut>`,
 * horodatage à moins de 5 minutes (rejeu refusé).
 */
export async function verifySlackSignature(
  signingSecret: string, timestamp: string | null, rawBody: string, signature: string | null, nowSeconds: number,
): Promise<SignatureVerdict> {
  if (!signingSecret || !timestamp || !signature) return 'missing';
  if (!/^\d{1,12}$/.test(timestamp)) return 'bad';
  if (Math.abs(nowSeconds - Number(timestamp)) > 300) return 'stale';
  const expected = 'v0=' + await hmacHex(signingSecret, `v0:${timestamp}:${rawBody}`);
  return safeEqual(expected, signature) ? 'ok' : 'bad';
}

export interface AlertIssue {
  id: string;
  title: string;
  event_count?: number | null;
  users?: number | null;
  regression_count?: number | null;
  last_release?: string | null;
}

export interface AlertImpact {
  clients?: number;
  staff?: number;
  anonymous?: number;
  checkout_blocked?: boolean;
  pending_orders?: Array<{ currency: string; count: number; total: number }>;
}

export interface SlackLabels {
  kind: Record<'new_issue' | 'regression' | 'frequency', string>;
  severity: Record<IssueSeverity, string>;
  occurrences: string;
  people: string;
  clients: string;
  staff: string;
  checkoutBlocked: string;
  pending: string;
  open: string;
  inProgress: string;
  resolve: string;
  ignore: string;
}

export const DEFAULT_SLACK_LABELS: SlackLabels = {
  kind: { new_issue: 'Problème nouveau', regression: 'Régression', frequency: 'Problème fréquent' },
  severity: { urgent: 'URGENT', watch: 'À surveiller', info: 'Pour information' },
  occurrences: 'occurrences',
  people: 'personnes',
  clients: 'clients touchés',
  staff: 'membres touchés',
  checkoutBlocked: 'Un client est bloqué au paiement',
  pending: 'en attente',
  open: 'Ouvrir',
  inProgress: 'En cours',
  resolve: 'Résoudre',
  ignore: 'Ignorer',
};

const ICON: Record<IssueSeverity, string> = { urgent: ':red_circle:', watch: ':large_orange_circle:', info: ':white_circle:' };

/** Le texte Slack n'interprète pas &, < et > tels quels. */
export function slackEscape(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function money(total: number, currency: string): string {
  return `${total.toFixed(2)} ${currency}`;
}

/** Le message d'une alerte : gravité, impact, lien, trois boutons. */
export function buildSlackAlert(args: {
  channel: string;
  kind: 'new_issue' | 'regression' | 'frequency';
  severity: IssueSeverity;
  issue: AlertIssue;
  impact?: AlertImpact | null;
  link: string;
  labels?: SlackLabels;
}): Record<string, unknown> {
  const L = args.labels ?? DEFAULT_SLACK_LABELS;
  const { issue, impact } = args;
  const facts: string[] = [];
  if (issue.event_count != null) facts.push(`${issue.event_count} ${L.occurrences}`);
  if (issue.users) facts.push(`${issue.users} ${L.people}`);
  if (impact?.clients) facts.push(`${impact.clients} ${L.clients}`);
  if (impact?.staff) facts.push(`${impact.staff} ${L.staff}`);
  for (const p of impact?.pending_orders ?? []) facts.push(`${p.count} ${L.pending} · ${money(p.total, p.currency)}`);
  const title = slackEscape(issue.title.slice(0, 200));
  const head = `${ICON[args.severity]} *${L.severity[args.severity]}* · ${L.kind[args.kind]}`;
  const lines = [head, `*${title}*`];
  if (impact?.checkout_blocked) lines.push(`:warning: ${L.checkoutBlocked}`);
  if (facts.length) lines.push(facts.join(' · '));
  const value = (status: string) => `${issue.id}|${status}`;
  return {
    channel: args.channel,
    text: `${L.severity[args.severity]} · ${L.kind[args.kind]} : ${title}`,
    blocks: [
      { type: 'section', text: { type: 'mrkdwn', text: lines.join('\n') } },
      {
        type: 'actions',
        block_id: 'sentinel_issue',
        elements: [
          { type: 'button', text: { type: 'plain_text', text: L.open }, url: args.link, action_id: 'open' },
          { type: 'button', text: { type: 'plain_text', text: L.inProgress }, value: value('in_progress'), action_id: 'set_in_progress' },
          { type: 'button', text: { type: 'plain_text', text: L.resolve }, value: value('resolved'), action_id: 'set_resolved', style: 'primary' },
          { type: 'button', text: { type: 'plain_text', text: L.ignore }, value: value('ignored'), action_id: 'set_ignored', style: 'danger' },
        ],
      },
    ],
  };
}

/** La fenêtre qui demande le motif d'« Ignorer » : le motif reste obligatoire. */
export function ignoreModal(issueId: string, labels: { title: string; reason: string; submit: string } = {
  title: 'Ignorer le problème', reason: 'Motif', submit: 'Ignorer',
}): Record<string, unknown> {
  return {
    type: 'modal',
    callback_id: 'sentinel_ignore',
    private_metadata: issueId,
    title: { type: 'plain_text', text: labels.title },
    submit: { type: 'plain_text', text: labels.submit },
    blocks: [{
      type: 'input', block_id: 'reason',
      label: { type: 'plain_text', text: labels.reason },
      element: { type: 'plain_text_input', action_id: 'value', min_length: 3, max_length: 500 },
    }],
  };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STATUSES = ['in_progress', 'resolved', 'ignored'] as const;
export type SlackStatus = typeof STATUSES[number];

export type SlackInteraction =
  | { type: 'status'; userId: string; issueId: string; status: SlackStatus; triggerId: string | null; responseUrl: string | null }
  | { type: 'ignore_submitted'; userId: string; issueId: string; note: string }
  | { type: 'none' };

/** Lit un clic (corps `payload=<JSON>`, DÉJÀ signé et vérifié). Tout le reste : rien. */
export function parseSlackInteraction(rawBody: string): SlackInteraction {
  let p: any;
  try {
    p = JSON.parse(new URLSearchParams(rawBody).get('payload') ?? '');
  } catch {
    return { type: 'none' };
  }
  const userId = typeof p?.user?.id === 'string' && /^[UW][A-Z0-9]{5,20}$/.test(p.user.id) ? p.user.id : null;
  if (!userId) return { type: 'none' };
  if (p.type === 'block_actions') {
    const a = Array.isArray(p.actions) ? p.actions[0] : null;
    const [issueId, status] = typeof a?.value === 'string' ? a.value.split('|') : [];
    if (!UUID.test(issueId ?? '') || !STATUSES.includes(status as SlackStatus)) return { type: 'none' };
    const responseUrl = typeof p.response_url === 'string' && /^https:\/\/hooks\.slack\.com\//.test(p.response_url) ? p.response_url : null;
    return { type: 'status', userId, issueId, status: status as SlackStatus, triggerId: typeof p.trigger_id === 'string' ? p.trigger_id : null, responseUrl };
  }
  if (p.type === 'view_submission' && p.view?.callback_id === 'sentinel_ignore') {
    const issueId = p.view.private_metadata;
    const note = String(p.view?.state?.values?.reason?.value?.value ?? '').trim();
    if (!UUID.test(issueId ?? '')) return { type: 'none' };
    return { type: 'ignore_submitted', userId, issueId, note };
  }
  return { type: 'none' };
}

export interface ProviderResult { ok: boolean; status: number | null; error: string | null; rateLimited: boolean }

/** Un appel à l'API Slack (chat.postMessage, views.open…). Slack rend 200 avec `ok:false`. */
export async function callSlack(fetchFn: typeof fetch, token: string, method: string, body: unknown): Promise<ProviderResult> {
  if (!/^[a-z]+\.[a-zA-Z.]+$/.test(method)) return { ok: false, status: null, error: 'BAD_METHOD', rateLimited: false };
  try {
    const res = await fetchFn(`https://slack.com/api/${method}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify(body),
    });
    if (res.status === 429) return { ok: false, status: 429, error: 'RATE_LIMITED', rateLimited: true };
    const data = await res.json().catch(() => null) as { ok?: boolean; error?: string } | null;
    if (!res.ok) return { ok: false, status: res.status, error: `HTTP_${res.status}`, rateLimited: false };
    if (!data?.ok) return { ok: false, status: res.status, error: String(data?.error ?? 'SLACK_NOT_OK').slice(0, 100), rateLimited: data?.error === 'ratelimited' };
    return { ok: true, status: res.status, error: null, rateLimited: false };
  } catch (e) {
    return { ok: false, status: null, error: e instanceof Error ? e.message.slice(0, 100) : 'NETWORK', rateLimited: false };
  }
}
