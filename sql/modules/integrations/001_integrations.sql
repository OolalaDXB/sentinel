-- Sentinel, module « integrations » — Slack et Jira, prêts et ÉTEINTS
-- (version 1).
--
-- La RÈGLE vit ici ; les SECRETS chez l'hôte, jamais en base en clair ni dans
-- le navigateur. Crochet facultatif de l'hôte :
--   public.sentinel_host_integration_secret(p_provider text, p_name text) RETURNS text
--     le secret demandé (Slack : bot_token, signing_secret ; Jira : email,
--     api_token, webhook_secret), ou NULL. Absent ⇒ le module est inerte.
-- Chaque intégration naît ÉTEINTE. Tant qu'elle l'est, ou qu'il lui manque un
-- réglage ou un secret, `sentinel_integration_credentials` ne rend AUCUN
-- secret et dit pourquoi : aucun appel ne peut partir.
--   - Slack : un canal d'alerte de plus, appelé par l'hôte avec ses autres
--     canaux (même règle, même plafond : l'alerte passe d'abord par
--     `_sentinel_alert`). Chaque envoi est tracé (`sentinel_integration_deliveries`).
--     Les boutons « En cours », « Résoudre », « Ignorer » arrivent signés :
--     l'hôte vérifie la signature, puis `sentinel_slack_apply_action` relie
--     l'auteur Slack à un exploitant connu, sinon refuse ; ignorer exige un motif.
--   - Jira : un ticket par problème, créé AU CLIC (`sentinel_jira_reserve`
--     par l'exploitant, puis `sentinel_jira_record_ticket` par le service) ;
--     le retour de Jira (webhook signé) PROPOSE la résolution, ne résout jamais.
-- Aucun mot de suppression : une correspondance se désactive.

CREATE TABLE IF NOT EXISTS public.sentinel_integrations (
  provider text PRIMARY KEY CHECK (provider IN ('slack', 'jira')),
  enabled boolean NOT NULL DEFAULT false,
  config jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid
);
INSERT INTO public.sentinel_integrations (provider) VALUES ('slack'), ('jira') ON CONFLICT (provider) DO NOTHING;

-- Qui est qui chez le tiers : un identifiant Slack → un exploitant.
CREATE TABLE IF NOT EXISTS public.sentinel_integration_users (
  provider text NOT NULL CHECK (provider IN ('slack')),
  external_id text NOT NULL CHECK (external_id ~ '^[UW][A-Z0-9]{5,20}$'),
  user_id uuid NOT NULL,
  active boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  PRIMARY KEY (provider, external_id)
);

-- Chaque appel au tiers, avec ce qu'il a rendu.
CREATE TABLE IF NOT EXISTS public.sentinel_integration_deliveries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider text NOT NULL CHECK (provider IN ('slack', 'jira')),
  action text NOT NULL CHECK (action IN ('alert', 'status', 'ticket', 'webhook', 'refused')),
  issue_id uuid REFERENCES public.sentinel_issues(id),
  ok boolean NOT NULL,
  http_status integer,
  error text CHECK (error IS NULL OR length(error) <= 300),
  at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sentinel_integration_deliveries_at_idx ON public.sentinel_integration_deliveries (provider, at DESC);
CREATE INDEX IF NOT EXISTS sentinel_integration_deliveries_issue_idx ON public.sentinel_integration_deliveries (issue_id);

-- Un ticket par problème. `reserved` = le clic est pris, l'appel est en cours.
CREATE TABLE IF NOT EXISTS public.sentinel_issue_tickets (
  issue_id uuid PRIMARY KEY REFERENCES public.sentinel_issues(id),
  provider text NOT NULL DEFAULT 'jira' CHECK (provider IN ('jira')),
  state text NOT NULL CHECK (state IN ('reserved', 'failed', 'open', 'closed')),
  ticket_key text UNIQUE CHECK (ticket_key IS NULL OR ticket_key ~ '^[A-Z][A-Z0-9]{1,9}-[0-9]{1,9}$'),
  ticket_url text CHECK (ticket_url IS NULL OR ticket_url ~ '^https://'),
  reserved_by uuid,
  reserved_at timestamptz,
  created_at timestamptz,
  closed_at timestamptz,
  resolution_proposed boolean NOT NULL DEFAULT false,
  last_error text CHECK (last_error IS NULL OR length(last_error) <= 300),
  CHECK ((state IN ('open', 'closed')) = (ticket_key IS NOT NULL))
);

-- L'histoire d'un ticket, vue de Sentinel.
CREATE TABLE IF NOT EXISTS public.sentinel_ticket_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  issue_id uuid NOT NULL REFERENCES public.sentinel_issues(id),
  at timestamptz NOT NULL DEFAULT now(),
  event text NOT NULL CHECK (event IN ('created', 'failed', 'closed', 'reopened')),
  actor uuid,
  detail text CHECK (detail IS NULL OR length(detail) <= 300)
);
CREATE INDEX IF NOT EXISTS sentinel_ticket_events_issue_idx ON public.sentinel_ticket_events (issue_id, at DESC);

ALTER TABLE public.sentinel_integrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_integration_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_integration_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_issue_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_ticket_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.sentinel_integrations, public.sentinel_integration_users, public.sentinel_integration_deliveries,
              public.sentinel_issue_tickets, public.sentinel_ticket_events FROM PUBLIC, anon, authenticated;

-- Les secrets que chaque intégration exige.
CREATE OR REPLACE FUNCTION public._sentinel_integration_secret_names(p_provider text)
 RETURNS text[]
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
  SELECT CASE p_provider
    WHEN 'slack' THEN ARRAY['bot_token', 'signing_secret']
    WHEN 'jira' THEN ARRAY['email', 'api_token', 'webhook_secret']
    ELSE ARRAY[]::text[] END;
$function$;

-- Un réglage est-il complet ? Rend NULL si oui, sinon la raison.
CREATE OR REPLACE FUNCTION public._sentinel_integration_config_problem(p_provider text, p_config jsonb)
 RETURNS text
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
BEGIN
  IF p_provider = 'slack' THEN
    IF coalesce(p_config->>'channel', '') !~ '^[CG][A-Z0-9]{6,20}$' THEN RETURN 'config_missing:channel'; END IF;
    RETURN NULL;
  ELSIF p_provider = 'jira' THEN
    IF coalesce(p_config->>'base_url', '') !~ '^https://[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net$' THEN RETURN 'config_missing:base_url'; END IF;
    IF coalesce(p_config->>'project_key', '') !~ '^[A-Z][A-Z0-9]{1,9}$' THEN RETURN 'config_missing:project_key'; END IF;
    IF length(btrim(coalesce(p_config->>'issue_type', ''))) NOT BETWEEN 1 AND 60 THEN RETURN 'config_missing:issue_type'; END IF;
    RETURN NULL;
  END IF;
  RETURN 'unknown_provider';
END;
$function$;

-- L'état d'une intégration et ses secrets. Les secrets ne sortent que si elle
-- est prête ; sinon la RAISON (disabled, config_missing:…, no_host_hook,
-- secret_missing:…). Interne.
CREATE OR REPLACE FUNCTION public._sentinel_integration_state(p_provider text, p_with_secrets boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v public.sentinel_integrations%ROWTYPE;
  v_problem text;
  v_name text;
  v_value text;
  v_secrets jsonb := '{}'::jsonb;
BEGIN
  SELECT * INTO v FROM public.sentinel_integrations WHERE provider = p_provider;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('provider', p_provider, 'ready', false, 'reason', 'unknown_provider');
  END IF;
  IF NOT v.enabled THEN
    RETURN jsonb_build_object('provider', p_provider, 'ready', false, 'reason', 'disabled', 'config', v.config);
  END IF;
  v_problem := public._sentinel_integration_config_problem(p_provider, v.config);
  IF v_problem IS NOT NULL THEN
    RETURN jsonb_build_object('provider', p_provider, 'ready', false, 'reason', v_problem, 'config', v.config);
  END IF;
  IF to_regprocedure('public.sentinel_host_integration_secret(text,text)') IS NULL THEN
    RETURN jsonb_build_object('provider', p_provider, 'ready', false, 'reason', 'no_host_hook', 'config', v.config);
  END IF;
  FOREACH v_name IN ARRAY public._sentinel_integration_secret_names(p_provider) LOOP
    BEGIN
      v_value := public.sentinel_host_integration_secret(p_provider, v_name);
    EXCEPTION WHEN OTHERS THEN
      v_value := NULL;
    END;
    IF v_value IS NULL OR btrim(v_value) = '' THEN
      RETURN jsonb_build_object('provider', p_provider, 'ready', false, 'reason', 'secret_missing:' || v_name, 'config', v.config);
    END IF;
    IF p_with_secrets THEN
      v_secrets := v_secrets || jsonb_build_object(v_name, v_value);
    END IF;
  END LOOP;
  RETURN jsonb_build_object('provider', p_provider, 'ready', true, 'reason', NULL, 'config', v.config)
         || CASE WHEN p_with_secrets THEN jsonb_build_object('secrets', v_secrets) ELSE '{}'::jsonb END;
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_integration_state(text, boolean) FROM PUBLIC, anon, authenticated;

-- Pour la fonction serveur de l'hôte (service seul).
CREATE OR REPLACE FUNCTION public.sentinel_integration_credentials(p_provider text)
 RETURNS jsonb
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  SELECT public._sentinel_integration_state(p_provider, true);
$function$;
REVOKE ALL ON FUNCTION public.sentinel_integration_credentials(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_integration_credentials(text) TO service_role;

-- Trace d'un appel (service seul).
CREATE OR REPLACE FUNCTION public.sentinel_integration_record(p_provider text, p_action text, p_issue uuid, p_ok boolean, p_status integer, p_error text)
 RETURNS void
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  INSERT INTO public.sentinel_integration_deliveries (provider, action, issue_id, ok, http_status, error)
  VALUES (p_provider, p_action, (SELECT id FROM public.sentinel_issues WHERE id = p_issue), p_ok, p_status, left(p_error, 300));
$function$;
REVOKE ALL ON FUNCTION public.sentinel_integration_record(text, text, uuid, boolean, integer, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_integration_record(text, text, uuid, boolean, integer, text) TO service_role;

-- Ce qu'un message ou un ticket dit d'un problème (service seul). Jamais de
-- pile, jamais d'adresse : le titre, la forme, les comptes, l'impact de l'hôte.
CREATE OR REPLACE FUNCTION public.sentinel_integration_issue_context(p_issue uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v public.sentinel_issues%ROWTYPE;
  v_users integer;
  v_impact jsonb;
BEGIN
  SELECT * INTO v FROM public.sentinel_issues WHERE id = p_issue;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  SELECT count(DISTINCT user_id)::int INTO v_users FROM public.sentinel_events WHERE issue_id = v.id AND user_id IS NOT NULL;
  IF to_regprocedure('public.sentinel_host_issue_impact(uuid)') IS NOT NULL THEN
    BEGIN
      v_impact := public.sentinel_host_issue_impact(v.id);
    EXCEPTION WHEN OTHERS THEN
      v_impact := NULL;
    END;
  END IF;
  RETURN jsonb_build_object(
    'id', v.id, 'title', left(v.title, 300), 'status', v.status, 'error_type', v.error_type, 'code', v.code,
    'fingerprint', v.fingerprint, 'event_count', v.event_count, 'users', v_users,
    'regression_count', v.regression_count, 'first_seen_at', v.first_seen_at, 'last_seen_at', v.last_seen_at,
    'last_release', v.last_release, 'impact', v_impact,
    'ticket', (SELECT jsonb_build_object('key', t.ticket_key, 'url', t.ticket_url, 'state', t.state)
                 FROM public.sentinel_issue_tickets t WHERE t.issue_id = v.id));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_integration_issue_context(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_integration_issue_context(uuid) TO service_role;

-- Un bouton Slack (service seul, APRÈS vérification de la signature par
-- l'hôte). L'auteur Slack doit être relié à un exploitant ENCORE exploitant ;
-- ignorer exige un motif. Le changement est inscrit au nom de l'exploitant.
CREATE OR REPLACE FUNCTION public.sentinel_slack_apply_action(p_external_user text, p_issue uuid, p_status text, p_note text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_user uuid;
  v_issue public.sentinel_issues%ROWTYPE;
  v_note text := nullif(btrim(coalesce(p_note, '')), '');
BEGIN
  IF NOT (public._sentinel_integration_state('slack', false)->>'ready')::boolean THEN
    RAISE EXCEPTION 'SENTINEL_INTEGRATION_INERT' USING ERRCODE = '55000';
  END IF;
  SELECT user_id INTO v_user FROM public.sentinel_integration_users
   WHERE provider = 'slack' AND external_id = p_external_user AND active;
  IF v_user IS NULL OR NOT public._sentinel_is_assignable(v_user) THEN
    INSERT INTO public.sentinel_integration_deliveries (provider, action, issue_id, ok, error)
    VALUES ('slack', 'refused', (SELECT id FROM public.sentinel_issues WHERE id = p_issue), false, 'UNKNOWN_SLACK_USER');
    RETURN jsonb_build_object('changed', false, 'refused', 'SLACK_USER_UNKNOWN');
  END IF;
  IF p_status IS NULL OR p_status NOT IN ('in_progress', 'resolved', 'ignored') THEN
    RAISE EXCEPTION 'SENTINEL_STATUS_INVALID' USING ERRCODE = '22023';
  END IF;
  IF p_status = 'ignored' AND v_note IS NULL THEN
    RAISE EXCEPTION 'SENTINEL_IGNORE_NEEDS_NOTE' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_issue FROM public.sentinel_issues WHERE id = p_issue FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'SENTINEL_ISSUE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_issue.status = p_status THEN
    RETURN jsonb_build_object('changed', false, 'status', p_status);
  END IF;
  INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note, release)
  VALUES (v_issue.id, v_issue.status, p_status, v_user, 'manual', left('Slack : ' || coalesce(v_note, ''), 500), v_issue.last_release);
  UPDATE public.sentinel_issues
     SET status = p_status, status_changed_at = now(), status_changed_by = v_user,
         status_note = left(v_note, 500),
         resolved_release = CASE WHEN p_status = 'resolved' THEN last_release ELSE resolved_release END
   WHERE id = v_issue.id;
  INSERT INTO public.sentinel_integration_deliveries (provider, action, issue_id, ok) VALUES ('slack', 'status', v_issue.id, true);
  RETURN jsonb_build_object('changed', true, 'status', p_status, 'actor', v_user);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_slack_apply_action(text, uuid, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_slack_apply_action(text, uuid, text, text) TO service_role;

-- « Créer un ticket Jira » : l'exploitant prend le clic (une fois par
-- problème ; une réservation de plus de 10 minutes ou ratée se reprend).
CREATE OR REPLACE FUNCTION public.sentinel_jira_reserve(p_issue uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_state jsonb;
  t public.sentinel_issue_tickets%ROWTYPE;
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  v_state := public._sentinel_integration_state('jira', false);
  IF NOT (v_state->>'ready')::boolean THEN
    RAISE EXCEPTION 'SENTINEL_INTEGRATION_INERT:%', v_state->>'reason' USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.sentinel_issues WHERE id = p_issue) THEN
    RAISE EXCEPTION 'SENTINEL_ISSUE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO t FROM public.sentinel_issue_tickets WHERE issue_id = p_issue FOR UPDATE;
  IF FOUND THEN
    IF t.state IN ('open', 'closed') THEN
      RAISE EXCEPTION 'SENTINEL_TICKET_EXISTS:%', t.ticket_key USING ERRCODE = '23505';
    END IF;
    IF t.state = 'reserved' AND t.reserved_at > now() - interval '10 minutes' THEN
      RAISE EXCEPTION 'SENTINEL_TICKET_IN_PROGRESS' USING ERRCODE = '55P03';
    END IF;
    UPDATE public.sentinel_issue_tickets
       SET state = 'reserved', reserved_by = auth.uid(), reserved_at = now(), last_error = NULL
     WHERE issue_id = p_issue;
  ELSE
    INSERT INTO public.sentinel_issue_tickets (issue_id, state, reserved_by, reserved_at)
    VALUES (p_issue, 'reserved', auth.uid(), now());
  END IF;
  RETURN jsonb_build_object('reserved', true, 'issue_id', p_issue);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_jira_reserve(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_jira_reserve(uuid) TO authenticated;

-- Le résultat RÉEL de Jira (service seul), à la suite de la réservation du
-- MÊME utilisateur, dans les 15 minutes. Sans clé : l'échec est gardé.
CREATE OR REPLACE FUNCTION public.sentinel_jira_record_ticket(p_issue uuid, p_user uuid, p_key text, p_url text, p_error text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  t public.sentinel_issue_tickets%ROWTYPE;
BEGIN
  SELECT * INTO t FROM public.sentinel_issue_tickets WHERE issue_id = p_issue FOR UPDATE;
  IF NOT FOUND OR t.state <> 'reserved' OR t.reserved_by IS DISTINCT FROM p_user
     OR p_user IS NULL OR t.reserved_at < now() - interval '15 minutes' THEN
    RAISE EXCEPTION 'SENTINEL_TICKET_NOT_RESERVED' USING ERRCODE = '42501';
  END IF;
  IF p_key IS NULL THEN
    UPDATE public.sentinel_issue_tickets SET state = 'failed', last_error = left(coalesce(p_error, 'JIRA_FAILED'), 300)
     WHERE issue_id = p_issue;
    INSERT INTO public.sentinel_ticket_events (issue_id, event, actor, detail) VALUES (p_issue, 'failed', p_user, left(p_error, 300));
    INSERT INTO public.sentinel_integration_deliveries (provider, action, issue_id, ok, error) VALUES ('jira', 'ticket', p_issue, false, left(p_error, 300));
    RETURN jsonb_build_object('ok', false);
  END IF;
  UPDATE public.sentinel_issue_tickets
     SET state = 'open', ticket_key = p_key, ticket_url = p_url, created_at = now(), last_error = NULL
   WHERE issue_id = p_issue;
  INSERT INTO public.sentinel_ticket_events (issue_id, event, actor, detail) VALUES (p_issue, 'created', p_user, p_key);
  INSERT INTO public.sentinel_integration_deliveries (provider, action, issue_id, ok) VALUES ('jira', 'ticket', p_issue, true);
  RETURN jsonb_build_object('ok', true, 'key', p_key);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_jira_record_ticket(uuid, uuid, text, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_jira_record_ticket(uuid, uuid, text, text, text) TO service_role;

-- Le retour de Jira (service seul, APRÈS vérification de la signature).
-- Fermé ⇒ résolution PROPOSÉE ; réouvert ⇒ noté. Le statut du problème ne
-- bouge jamais d'ici. Un ticket inconnu est ignoré.
CREATE OR REPLACE FUNCTION public.sentinel_jira_webhook(p_key text, p_event text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  t public.sentinel_issue_tickets%ROWTYPE;
BEGIN
  IF p_event IS NULL OR p_event NOT IN ('closed', 'reopened') THEN
    RETURN jsonb_build_object('ignored', 'event');
  END IF;
  SELECT * INTO t FROM public.sentinel_issue_tickets WHERE ticket_key = p_key FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ignored', 'unknown_ticket');
  END IF;
  IF p_event = 'closed' AND t.state = 'open' THEN
    UPDATE public.sentinel_issue_tickets SET state = 'closed', closed_at = now(), resolution_proposed = true WHERE issue_id = t.issue_id;
  ELSIF p_event = 'reopened' AND t.state = 'closed' THEN
    UPDATE public.sentinel_issue_tickets SET state = 'open', closed_at = NULL, resolution_proposed = false WHERE issue_id = t.issue_id;
  ELSE
    RETURN jsonb_build_object('ignored', 'no_change');
  END IF;
  INSERT INTO public.sentinel_ticket_events (issue_id, event, detail) VALUES (t.issue_id, p_event, p_key);
  INSERT INTO public.sentinel_integration_deliveries (provider, action, issue_id, ok) VALUES ('jira', 'webhook', t.issue_id, true);
  RETURN jsonb_build_object('event', p_event, 'issue_id', t.issue_id);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_jira_webhook(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_jira_webhook(text, text) TO service_role;

-- Le ticket d'un problème et son histoire (exploitant).
CREATE OR REPLACE FUNCTION public.sentinel_issue_ticket(p_issue uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  RETURN jsonb_build_object(
    'jira', public._sentinel_integration_state('jira', false) - 'config',
    'ticket', (SELECT to_jsonb(t) - 'reserved_by' FROM public.sentinel_issue_tickets t WHERE t.issue_id = p_issue),
    'events', coalesce((SELECT jsonb_agg(jsonb_build_object('at', e.at, 'event', e.event, 'detail', e.detail) ORDER BY e.at DESC)
                          FROM public.sentinel_ticket_events e WHERE e.issue_id = p_issue), '[]'::jsonb));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_issue_ticket(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_issue_ticket(uuid) TO authenticated;

-- Réglages, correspondances et dernières traces (exploitant). Aucun secret.
CREATE OR REPLACE FUNCTION public.sentinel_integration_list()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_operators jsonb := '[]'::jsonb;
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  IF to_regprocedure('public.sentinel_host_operators()') IS NOT NULL THEN
    SELECT coalesce(jsonb_agg(jsonb_build_object('user_id', o.user_id, 'label', o.label) ORDER BY o.label), '[]'::jsonb)
      INTO v_operators FROM public.sentinel_host_operators() o;
  END IF;
  RETURN jsonb_build_object(
    'operators', v_operators,
    'integrations', (SELECT jsonb_agg(jsonb_build_object('provider', i.provider, 'enabled', i.enabled, 'config', i.config,
                                                          'state', public._sentinel_integration_state(i.provider, false) - 'config',
                                                          'updated_at', i.updated_at) ORDER BY i.provider)
                       FROM public.sentinel_integrations i),
    'users', coalesce((SELECT jsonb_agg(jsonb_build_object('provider', u.provider, 'external_id', u.external_id, 'user_id', u.user_id,
                                                            'active', u.active) ORDER BY u.external_id)
                         FROM public.sentinel_integration_users u), '[]'::jsonb),
    'deliveries', coalesce((SELECT jsonb_agg(d ORDER BY d.at DESC) FROM (
                              SELECT provider, action, issue_id, ok, http_status, error, at
                                FROM public.sentinel_integration_deliveries ORDER BY at DESC LIMIT 30) d), '[]'::jsonb));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_integration_list() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_integration_list() TO authenticated;

-- Régler une intégration (exploitant). L'allumer avec un réglage incomplet
-- est refusé ; un secret manquant ne l'est pas (il se pose chez l'hôte) :
-- l'état le dit, et rien ne part.
CREATE OR REPLACE FUNCTION public.sentinel_integration_save(p_provider text, p_enabled boolean, p_config jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_config jsonb;
  v_problem text;
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.sentinel_integrations WHERE provider = p_provider) THEN
    RAISE EXCEPTION 'SENTINEL_INTEGRATION_UNKNOWN' USING ERRCODE = '22023';
  END IF;
  v_config := CASE p_provider
    WHEN 'slack' THEN jsonb_strip_nulls(jsonb_build_object('channel', nullif(btrim(coalesce(p_config->>'channel', '')), '')))
    ELSE jsonb_strip_nulls(jsonb_build_object(
      'base_url', nullif(rtrim(btrim(coalesce(p_config->>'base_url', '')), '/'), ''),
      'project_key', nullif(upper(btrim(coalesce(p_config->>'project_key', ''))), ''),
      'issue_type', nullif(btrim(coalesce(p_config->>'issue_type', '')), '')))
  END;
  v_problem := public._sentinel_integration_config_problem(p_provider, v_config);
  IF coalesce(p_enabled, false) AND v_problem IS NOT NULL THEN
    RAISE EXCEPTION 'SENTINEL_INTEGRATION_CONFIG:%', v_problem USING ERRCODE = '22023';
  END IF;
  UPDATE public.sentinel_integrations
     SET enabled = coalesce(p_enabled, false), config = v_config, updated_at = now(), updated_by = auth.uid()
   WHERE provider = p_provider;
  RETURN public._sentinel_integration_state(p_provider, false);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_integration_save(text, boolean, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_integration_save(text, boolean, jsonb) TO authenticated;

-- Relier un identifiant Slack à un exploitant connu, ou désactiver le lien.
CREATE OR REPLACE FUNCTION public.sentinel_integration_user_save(p_provider text, p_external_id text, p_user uuid, p_active boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  IF coalesce(p_active, true) AND NOT public._sentinel_is_assignable(p_user) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_ASSIGNABLE' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.sentinel_integration_users (provider, external_id, user_id, active, updated_by)
  VALUES (p_provider, upper(btrim(p_external_id)), p_user, coalesce(p_active, true), auth.uid())
  ON CONFLICT (provider, external_id) DO UPDATE
    SET user_id = EXCLUDED.user_id, active = EXCLUDED.active, updated_at = now(), updated_by = auth.uid();
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_integration_user_save(text, text, uuid, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_integration_user_save(text, text, uuid, boolean) TO authenticated;
