-- Module « report », schéma 001 : un utilisateur signale un défaut lui-même.
--
-- Un signalement est un ÉVÉNEMENT Sentinel comme un autre, passé par
-- `sentinel_ingest` (boutique contrôlée par l'hôte, alerte « nouveau
-- problème », tri, attribution, prompt de correction) ; chaque signalement
-- est son propre problème (empreinte tirée au hasard) et porte le code
-- `USER_REPORT`. Les lignes de console jointes arrivent dans le fil
-- d'actions, catégorie `log`, déjà masquées par la fonction de réception.
--
-- Garde : un compte VÉRIFIÉ (pas de signalement anonyme), 3 par minute et
-- 20 par heure par compte, plus le plafond de `sentinel_ingest`. Service seul.
CREATE OR REPLACE FUNCTION public.sentinel_report_submit(p_report jsonb, p_user uuid, p_rate_key text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_message text := btrim(coalesce(p_report->>'message', ''));
  v_surface text := coalesce(p_report->>'surface', 'unknown');
  v_console jsonb := CASE WHEN jsonb_typeof(p_report->'console') = 'array' THEN p_report->'console' ELSE '[]'::jsonb END;
  v_trail jsonb := CASE WHEN jsonb_typeof(p_report->'breadcrumbs') = 'array' THEN p_report->'breadcrumbs' ELSE '[]'::jsonb END;
  v_lines jsonb;
  v_res jsonb;
BEGIN
  IF p_user IS NULL THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'AUTH_REQUIRED');
  END IF;
  IF length(v_message) = 0 OR length(v_message) > 1000
     OR jsonb_array_length(v_console) > 30 OR jsonb_array_length(v_trail) > 20
     OR length(p_report::text) > 32768 THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'INVALID');
  END IF;
  IF public.sentinel_rate_hit('report:' || coalesce(p_rate_key, 'none'), 3)
     OR (SELECT count(*) FROM public.sentinel_events
          WHERE user_id = p_user AND code = 'USER_REPORT' AND received_at > now() - interval '1 hour') >= 20 THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'RATE_LIMITED');
  END IF;

  -- Fil d'actions + lignes de console, dans l'ordre du temps.
  SELECT coalesce(jsonb_agg(x.item ORDER BY x.at), '[]'::jsonb) INTO v_lines
    FROM (SELECT t->>'at' AS at, jsonb_build_object('at', t->>'at', 'category', t->>'category', 'message', left(t->>'message', 300)) AS item
            FROM jsonb_array_elements(v_trail) t
           WHERE t->>'category' IN ('navigation', 'query', 'action', 'log')
          UNION ALL
          SELECT c->>'at', jsonb_build_object('at', c->>'at', 'category', 'log',
                   'message', left((c->>'level') || ' : ' || coalesce(c->>'text', ''), 320))
            FROM jsonb_array_elements(v_console) c
           WHERE c->>'level' IN ('error', 'warn', 'info', 'log')) x;

  v_res := public.sentinel_ingest(jsonb_build_object(
    'v', 1,
    'fingerprint', 'user_report:' || replace(gen_random_uuid()::text, '-', ''),
    'occurred_at', now(),
    'release', nullif(p_report->>'release', ''),
    'environment', 'production',
    'surface', v_surface,
    'error', jsonb_build_object('type', 'unknown', 'name', 'UserReport', 'code', 'USER_REPORT',
               'message', left('Signalement : ' || v_message, 1000)),
    'url', nullif(p_report->>'url', ''),
    'claimed_tenant', nullif(p_report->>'claimed_tenant', ''),
    'breadcrumbs', v_lines,
    'context', jsonb_build_object('user_report', true,
                 'console_included', jsonb_array_length(v_console) > 0,
                 'console_lines', jsonb_array_length(v_console))),
    'report:' || coalesce(p_rate_key, 'none'), p_user);
  IF NOT coalesce((v_res->>'accepted')::boolean, false) THEN
    RETURN v_res;
  END IF;
  RETURN jsonb_build_object('accepted', true, 'issue_id', v_res->'issue_id', 'event_id', v_res->'event_id');
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_report_submit(jsonb, uuid, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_report_submit(jsonb, uuid, text) TO service_role;
