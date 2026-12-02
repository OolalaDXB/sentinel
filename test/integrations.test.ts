/**
 * Module « integrations » : signatures, messages, clics, appels — avec des
 * API Slack et Jira SIMULÉES (refus, débit, panne). Paquet seul.
 */
import { describe, expect, it, vi } from 'vitest';
import {
  buildJiraIssue, buildSlackAlert, callSlack, createJiraIssue, ignoreModal, integrationReason,
  parseJiraWebhook, parseSlackInteraction, verifyJiraSignature, verifySlackSignature,
} from '../src/modules/integrations/index.ts';

const ISSUE = { id: '11111111-2222-3333-4444-555555555555', title: 'Panier <vide> & caisse', event_count: 7, users: 3 };
async function hmac(secret: string, msg: string): Promise<string> {
  const e = new TextEncoder();
  const k = await crypto.subtle.importKey('raw', e.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC', k, e.encode(msg))), (b) => b.toString(16).padStart(2, '0')).join('');
}
const slackSig = async (secret: string, ts: string, body: string) => 'v0=' + await hmac(secret, `v0:${ts}:${body}`);
const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('Slack : la signature', () => {
  const body = 'payload=%7B%7D';
  it('juste et fraîche : acceptée', async () => {
    expect(await verifySlackSignature('s3cret', '1000', body, await slackSig('s3cret', '1000', body), 1100)).toBe('ok');
  });
  it('mauvais secret ou corps changé : refusée', async () => {
    expect(await verifySlackSignature('s3cret', '1000', body, await slackSig('autre', '1000', body), 1100)).toBe('bad');
    expect(await verifySlackSignature('s3cret', '1000', body + 'x', await slackSig('s3cret', '1000', body), 1100)).toBe('bad');
  });
  it('plus de 5 minutes : rejeu refusé, même bien signé', async () => {
    expect(await verifySlackSignature('s3cret', '1000', body, await slackSig('s3cret', '1000', body), 1301)).toBe('stale');
    expect(await verifySlackSignature('s3cret', '1000', body, await slackSig('s3cret', '1000', body), 1300)).toBe('ok');
  });
  it('sans en-tête ou sans secret : refusée', async () => {
    expect(await verifySlackSignature('', '1000', body, 'v0=00', 1000)).toBe('missing');
    expect(await verifySlackSignature('s3cret', null, body, 'v0=00', 1000)).toBe('missing');
  });
});

describe('Slack : le message', () => {
  it('gravité, impact, lien, trois boutons ; texte échappé', () => {
    const m = buildSlackAlert({
      channel: 'C0123456', kind: 'regression', severity: 'urgent', issue: ISSUE,
      impact: { clients: 2, checkout_blocked: true, pending_orders: [{ currency: 'EUR', count: 1, total: 120.5 }] },
      link: 'https://example.org/issues/' + ISSUE.id,
    }) as any;
    const text = m.blocks[0].text.text as string;
    expect(text).toContain('URGENT');
    expect(text).toContain('Régression');
    expect(text).toContain('bloqué au paiement');
    expect(text).toContain('120.50 EUR');
    expect(text).toContain('Panier &lt;vide&gt; &amp; caisse');
    const actions = m.blocks[1].elements.map((e: any) => e.action_id);
    expect(actions).toEqual(['open', 'set_in_progress', 'set_resolved', 'set_ignored']);
    expect(m.blocks[1].elements[0].url).toContain(ISSUE.id);
  });
  it('la fenêtre d’« Ignorer » exige un motif', () => {
    const v = ignoreModal(ISSUE.id) as any;
    expect(v.private_metadata).toBe(ISSUE.id);
    expect(v.blocks[0].element.min_length).toBeGreaterThanOrEqual(3);
  });
});

describe('Slack : les clics', () => {
  const enc = (p: unknown) => 'payload=' + encodeURIComponent(JSON.stringify(p));
  it('un bouton de statut', () => {
    const r = parseSlackInteraction(enc({ type: 'block_actions', user: { id: 'U0BANC01' }, trigger_id: 't1',
      response_url: 'https://hooks.slack.com/actions/x', actions: [{ value: `${ISSUE.id}|resolved` }] }));
    expect(r).toEqual({ type: 'status', userId: 'U0BANC01', issueId: ISSUE.id, status: 'resolved', triggerId: 't1', responseUrl: 'https://hooks.slack.com/actions/x' });
  });
  it('un statut hors liste, un identifiant forgé, une adresse de réponse étrangère : écartés', () => {
    expect(parseSlackInteraction(enc({ type: 'block_actions', user: { id: 'U0BANC01' }, actions: [{ value: `${ISSUE.id}|unresolved` }] })).type).toBe('none');
    expect(parseSlackInteraction(enc({ type: 'block_actions', user: { id: 'U0BANC01' }, actions: [{ value: `x' or 1=1|resolved` }] })).type).toBe('none');
    expect(parseSlackInteraction(enc({ type: 'block_actions', user: { id: 'bob' }, actions: [{ value: `${ISSUE.id}|resolved` }] })).type).toBe('none');
    const r = parseSlackInteraction(enc({ type: 'block_actions', user: { id: 'U0BANC01' }, response_url: 'https://evil.example/x', actions: [{ value: `${ISSUE.id}|resolved` }] }));
    expect(r.type === 'status' && r.responseUrl).toBe(null);
  });
  it('le motif d’« Ignorer »', () => {
    const r = parseSlackInteraction(enc({ type: 'view_submission', user: { id: 'U0BANC01' },
      view: { callback_id: 'sentinel_ignore', private_metadata: ISSUE.id, state: { values: { reason: { value: { value: '  Bruit connu ' } } } } } }));
    expect(r).toEqual({ type: 'ignore_submitted', userId: 'U0BANC01', issueId: ISSUE.id, note: 'Bruit connu' });
  });
  it('un corps illisible : rien', () => {
    expect(parseSlackInteraction('payload=%7Bpas-du-json').type).toBe('none');
  });
});

describe('Slack : l’API simulée', () => {
  it('succès', async () => {
    const f = vi.fn(async () => reply(200, { ok: true }));
    expect((await callSlack(f as any, 'xoxb', 'chat.postMessage', {})).ok).toBe(true);
    expect((f.mock.calls[0] as any)[1].headers.Authorization).toBe('Bearer xoxb');
  });
  it('refus (200 + ok:false), débit (429), panne (réseau)', async () => {
    expect(await callSlack((async () => reply(200, { ok: false, error: 'invalid_auth' })) as any, 'x', 'chat.postMessage', {}))
      .toMatchObject({ ok: false, error: 'invalid_auth' });
    expect(await callSlack((async () => reply(429, {})) as any, 'x', 'chat.postMessage', {})).toMatchObject({ ok: false, rateLimited: true });
    expect(await callSlack((async () => { throw new Error('ECONNRESET'); }) as any, 'x', 'chat.postMessage', {})).toMatchObject({ ok: false, error: 'ECONNRESET' });
  });
});

describe('Jira', () => {
  it('le ticket porte gravité, impact, lien et prompt', () => {
    const b = buildJiraIssue({ projectKey: 'SIL', issueType: 'Bug', severity: 'watch', issue: ISSUE,
      impact: { clients: 2 }, link: 'https://example.org/x', prompt: 'Corriger la règle' }) as any;
    expect(b.fields.summary).toBe('[À surveiller] Panier <vide> & caisse');
    const text = JSON.stringify(b.fields.description);
    expect(text).toContain('clients : 2');
    expect(text).toContain('https://example.org/x');
    expect(text).toContain('Corriger la règle');
  });
  it('création simulée : clé lue, adresse du ticket', async () => {
    const f = vi.fn(async () => reply(201, { key: 'SIL-12' }));
    const r = await createJiraIssue(f as any, 'https://oolala.atlassian.net', 'bot@example.com', 'tok', { fields: {}, _priority: 'High' });
    expect(r).toMatchObject({ ok: true, key: 'SIL-12', url: 'https://oolala.atlassian.net/browse/SIL-12' });
    expect(JSON.parse((f.mock.calls[0] as any)[1].body)).not.toHaveProperty('_priority');
  });
  it('refus 401, débit, domaine étranger : pas de clé', async () => {
    expect(await createJiraIssue((async () => reply(401, { errorMessages: ['Unauthorized'] })) as any, 'https://oolala.atlassian.net', 'a', 'b', {}))
      .toMatchObject({ ok: false, key: null, error: 'HTTP_401: Unauthorized' });
    expect(await createJiraIssue((async () => reply(429, {})) as any, 'https://oolala.atlassian.net', 'a', 'b', {})).toMatchObject({ rateLimited: true });
    const f = vi.fn();
    expect(await createJiraIssue(f as any, 'https://evil.example.com', 'a', 'b', {})).toMatchObject({ ok: false, error: 'BAD_BASE_URL' });
    expect(f).not.toHaveBeenCalled();
  });
  it('webhook : signature, puis fermé / réouvert', async () => {
    const body = JSON.stringify({ issue: { key: 'SIL-12', fields: { status: { statusCategory: { key: 'done' } } } }, changelog: { items: [{ field: 'status' }] } });
    const h = 'sha256=' + await hmac('hook', body);
    expect(await verifyJiraSignature('hook', body, h)).toBe('ok');
    expect(await verifyJiraSignature('hook', body + ' ', h)).toBe('bad');
    expect(await verifyJiraSignature('hook', body, null)).toBe('missing');
    expect(parseJiraWebhook(body)).toEqual({ key: 'SIL-12', event: 'closed' });
    expect(parseJiraWebhook(body.replace('"done"', '"indeterminate"'))).toEqual({ key: 'SIL-12', event: 'reopened' });
    expect(parseJiraWebhook(body.replace('"field":"status"', '"field":"summary"'))).toBe(null);
  });
  it('raison d’inertie lue', () => {
    expect(integrationReason('secret_missing:bot_token')).toEqual({ kind: 'secret_missing', detail: 'bot_token' });
    expect(integrationReason(null).kind).toBe(null);
  });
});
