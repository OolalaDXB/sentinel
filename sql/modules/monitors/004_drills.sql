-- Module « monitors », schéma 004 : un moniteur qui n'a jamais rougi est
-- ÉPROUVÉ chaque mois, sans réveiller personne.
--
-- Un contrôle qui n'a jamais rougi n'a peut-être jamais rien mesuré : le
-- geste « Éprouver » existait, personne ne le faisait (13 moniteurs, aucun
-- éprouvé, constat du 2026-11-10). `sentinel_monitor_drills_due(p_now, p_max)`,
-- planifiée par l'hôte, éprouve chaque jour au plus `p_max` moniteurs dont le
-- dernier exercice date de plus de 30 jours (le plus ancien d'abord) :
--   - l'exercice est SILENCIEUX : pendant son alerte, le réglage
--     `sentinel.alert_silent` vaut `on` ; l'hôte peut ne rien envoyer et
--     rendre vrai (le chemin de décision est éprouvé, pas le canal), et une
--     alerte silencieuse ne compte pas dans le plafond de 10 par heure ;
--   - un exercice dont l'alerte n'est PAS partie ouvre un problème
--     `monitor_unproven:<nom>`, lui alerté pour de vrai ;
--   - le passage rend un résumé, et l'hôte reçoit `drill_summary` (alerte de
--     synthèse, `p_issue` NULL) quand au moins un moniteur a été éprouvé :
--     c'est elle qui éprouve le CANAL.
-- Le geste manuel « Éprouver » reste bruyant, comme avant.
ALTER TABLE public.sentinel_alerts ADD COLUMN IF NOT EXISTS silent boolean NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION public._sentinel_alert(p_kind text, p_issue uuid, p_payload jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_rule public.sentinel_alert_rules%ROWTYPE;
  v_ok boolean := false;
  v_err text;
  v_silent boolean := coalesce(current_setting('sentinel.alert_silent', true), '') = 'on';
BEGIN
  SELECT * INTO v_rule FROM public.sentinel_alert_rules WHERE kind = p_kind;
  IF NOT FOUND OR NOT v_rule.enabled THEN
    RETURN false;
  END IF;
  IF EXISTS (SELECT 1 FROM public.sentinel_issues WHERE id = p_issue AND status = 'ignored') THEN
    RETURN false;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_alert'));
  IF NOT v_silent AND (SELECT count(*) FROM public.sentinel_alerts
                        WHERE requested_at > now() - interval '1 hour' AND NOT silent) >= 10 THEN
    RETURN false;
  END IF;
  IF p_kind = 'frequency' AND EXISTS (
    SELECT 1 FROM public.sentinel_alerts
     WHERE issue_id = p_issue AND kind = 'frequency'
       AND requested_at > now() - make_interval(mins => v_rule.cooldown_minutes)) THEN
    RETURN false;
  END IF;
  BEGIN
    v_ok := coalesce(public.sentinel_host_alert(p_kind, p_issue, p_payload), false);
  EXCEPTION WHEN OTHERS THEN
    v_ok := false;
    v_err := left(SQLERRM, 300);
  END;
  INSERT INTO public.sentinel_alerts (issue_id, kind, dispatched, error, silent)
  VALUES (p_issue, p_kind, v_ok, CASE WHEN v_ok THEN NULL ELSE coalesce(v_err, 'NOT_DISPATCHED') END, v_silent);
  RETURN v_ok;
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_alert(text, uuid, jsonb) FROM PUBLIC, anon, authenticated;

-- Un événement synthétique : l'exercice sans alerte a son titre.
CREATE OR REPLACE FUNCTION public._sentinel_monitor_event(p_kind text, p_monitor public.sentinel_monitors, p_extra jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_title text;
  v_error text := left(regexp_replace(coalesce(p_monitor.last_error, ''), '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '[email]', 'g'), 300);
BEGIN
  v_title := CASE p_kind
    WHEN 'monitor_failed' THEN 'Tâche ' || p_monitor.name || ' en échec' || CASE WHEN v_error <> '' THEN ' : ' || v_error ELSE '' END
    WHEN 'monitor_drill' THEN 'Exercice : retard simulé de la tâche ' || p_monitor.name
    WHEN 'monitor_unproven' THEN 'Moniteur ' || p_monitor.name || ' : l''exercice n''a pas fait partir d''alerte'
    ELSE 'Tâche ' || p_monitor.name || ' muette depuis ' || coalesce(to_char(p_monitor.last_success_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC', 'toujours')
  END;
  RETURN public.sentinel_ingest(jsonb_build_object(
    'v', 1,
    'fingerprint', p_kind || ':' || p_monitor.name,
    'occurred_at', now(),
    'release', NULL,
    'environment', 'production',
    'surface', 'unknown',
    'error', jsonb_build_object('type', 'unknown', 'name', 'Monitor', 'message', left(v_title, 1000), 'code', upper(p_kind)),
    'url', NULL,
    'claimed_tenant', NULL,
    'breadcrumbs', '[]'::jsonb,
    'context', jsonb_build_object(
      'monitor', p_monitor.name, 'kind', p_kind,
      'expected_every_minutes', p_monitor.expected_every_minutes,
      'tolerance_minutes', p_monitor.tolerance_minutes,
      'last_success_at', p_monitor.last_success_at,
      'last_failure_at', p_monitor.last_failure_at) || coalesce(p_extra, '{}'::jsonb)),
    'monitor:' || p_monitor.name, NULL);
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_monitor_event(text, public.sentinel_monitors, jsonb) FROM PUBLIC, anon, authenticated;

-- L'exercice lui-même, sans garde : appelé par le geste de l'exploitant ou
-- par le passage mensuel.
CREATE OR REPLACE FUNCTION public._sentinel_monitor_drill_run(p_name text, p_actor uuid, p_silent boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  m public.sentinel_monitors%ROWTYPE;
  v_res jsonb;
  v_issue uuid;
  v_dispatched boolean;
  v_from text;
  v_before bigint;
  v_prev text := coalesce(current_setting('sentinel.alert_silent', true), '');
BEGIN
  SELECT * INTO m FROM public.sentinel_monitors WHERE name = p_name FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'SENTINEL_MONITOR_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  -- Compter AVANT : une alerte d'un exercice précédent ne prouve pas celui-ci.
  SELECT count(*) INTO v_before FROM public.sentinel_alerts a
    JOIN public.sentinel_issues i ON i.id = a.issue_id
   WHERE i.fingerprint = 'monitor_drill:' || m.name AND a.dispatched;
  PERFORM set_config('sentinel.alert_silent', CASE WHEN p_silent THEN 'on' ELSE '' END, true);
  v_res := public._sentinel_monitor_event('monitor_drill', m, jsonb_build_object('drill', true, 'silent', p_silent));
  PERFORM set_config('sentinel.alert_silent', v_prev, true);
  IF NOT coalesce((v_res->>'accepted')::boolean, false) THEN
    v_dispatched := false;
  ELSE
    v_issue := (v_res->>'issue_id')::uuid;
    v_dispatched := (SELECT count(*) FROM public.sentinel_alerts a WHERE a.issue_id = v_issue AND a.dispatched) > v_before;
    SELECT status INTO v_from FROM public.sentinel_issues WHERE id = v_issue;
    IF v_from IS DISTINCT FROM 'resolved' THEN
      UPDATE public.sentinel_issues
         SET status = 'resolved', status_changed_at = now(), status_changed_by = p_actor,
             status_note = 'Exercice de moniteur', resolved_release = NULL
       WHERE id = v_issue;
      INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
      VALUES (v_issue, v_from, 'resolved', p_actor, 'manual', 'Exercice de moniteur');
    END IF;
  END IF;
  UPDATE public.sentinel_monitors SET last_drill_at = now(), last_drill_dispatched = v_dispatched WHERE name = p_name;
  RETURN jsonb_build_object('dispatched', v_dispatched, 'issue_id', v_issue, 'reason', v_res->>'reason');
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_monitor_drill_run(text, uuid, boolean) FROM PUBLIC, anon, authenticated;

-- Le geste de l'exploitant : inchangé pour lui, bruyant.
CREATE OR REPLACE FUNCTION public.sentinel_monitor_drill(p_name text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  RETURN public._sentinel_monitor_drill_run(p_name, auth.uid(), false);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_monitor_drill(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_monitor_drill(text) TO authenticated;

-- Le passage planifié (service seul). Rejoué le même jour, il ne refait rien.
CREATE OR REPLACE FUNCTION public.sentinel_monitor_drills_due(p_now timestamptz DEFAULT now(), p_max integer DEFAULT 3)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  m public.sentinel_monitors%ROWTYPE;
  v_res jsonb;
  v_drilled text[] := ARRAY[]::text[];
  v_failed text[] := ARRAY[]::text[];
BEGIN
  IF NOT coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'monitors'), false) THEN
    RETURN jsonb_build_object('skipped', 'disabled');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_monitor_drills_due'));
  FOR m IN SELECT * FROM public.sentinel_monitors
            WHERE enabled AND (last_drill_at IS NULL OR last_drill_at < p_now - interval '30 days')
            ORDER BY last_drill_at NULLS FIRST, name
            LIMIT greatest(0, least(coalesce(p_max, 3), 10)) LOOP
    v_res := public._sentinel_monitor_drill_run(m.name, NULL, true);
    v_drilled := v_drilled || m.name;
    IF NOT coalesce((v_res->>'dispatched')::boolean, false) THEN
      v_failed := v_failed || m.name;
      PERFORM public._sentinel_monitor_event('monitor_unproven', m,
        jsonb_build_object('drill_reason', v_res->>'reason'));
    END IF;
  END LOOP;
  IF array_length(v_drilled, 1) > 0 THEN
    BEGIN
      PERFORM public.sentinel_host_alert('drill_summary', NULL, jsonb_build_object(
        'drilled', to_jsonb(v_drilled), 'failed', to_jsonb(v_failed),
        'unproven_left', (SELECT count(*) FROM public.sentinel_monitors
                           WHERE enabled AND ever_red_at IS NULL AND last_drill_dispatched IS NOT TRUE)));
    EXCEPTION WHEN OTHERS THEN
      NULL;
    END;
  END IF;
  RETURN jsonb_build_object('drilled', to_jsonb(v_drilled), 'failed', to_jsonb(v_failed));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_monitor_drills_due(timestamptz, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_monitor_drills_due(timestamptz, integer) TO service_role;
