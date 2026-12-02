-- Module « report », schéma 002 : des PIÈCES JOINTES (capture d'écran,
-- fichier) au signalement.
--
-- Le paquet ne range aucun fichier : le navigateur les dépose chez l'hôte,
-- puis le signalement n'en porte que les RÉFÉRENCES (3 au plus, 200
-- caractères, sans « .. »). `sentinel_host_report_attachments(utilisateur,
-- références)` rend celles qui sont vraiment à CET utilisateur, avec leur
-- type et leur taille ; le reste est compté (`attachments_refused`), jamais
-- joint. Sans crochet, ou s'il lève, le signalement part SANS pièce jointe.
-- Rien d'autre ne change par rapport au schéma 001.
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
  v_refs jsonb := CASE WHEN jsonb_typeof(p_report->'attachments') = 'array' THEN p_report->'attachments' ELSE '[]'::jsonb END;
  v_files jsonb := '[]'::jsonb;
  v_lines jsonb;
  v_res jsonb;
BEGIN
  IF p_user IS NULL THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'AUTH_REQUIRED');
  END IF;
  IF length(v_message) = 0 OR length(v_message) > 1000
     OR jsonb_array_length(v_console) > 30 OR jsonb_array_length(v_trail) > 20
     OR jsonb_array_length(v_refs) > 3
     OR EXISTS (SELECT 1 FROM jsonb_array_elements(v_refs) r
                 WHERE jsonb_typeof(r) <> 'string' OR length(r #>> '{}') > 200 OR (r #>> '{}') LIKE '%..%')
     OR length(p_report::text) > 32768 THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'INVALID');
  END IF;
  IF public.sentinel_rate_hit('report:' || coalesce(p_rate_key, 'none'), 3)
     OR (SELECT count(*) FROM public.sentinel_events
          WHERE user_id = p_user AND code = 'USER_REPORT' AND received_at > now() - interval '1 hour') >= 20 THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'RATE_LIMITED');
  END IF;

  -- Pièces jointes : l'HÔTE dit ce qui est vraiment à cet utilisateur ; sans
  -- crochet, ou si le crochet lève, rien n'est joint (le texte part quand même).
  IF jsonb_array_length(v_refs) > 0 AND to_regprocedure('public.sentinel_host_report_attachments(uuid,jsonb)') IS NOT NULL THEN
    BEGIN
      v_files := coalesce(public.sentinel_host_report_attachments(p_user, v_refs), '[]'::jsonb);
      IF jsonb_typeof(v_files) <> 'array' THEN v_files := '[]'::jsonb; END IF;
    EXCEPTION WHEN OTHERS THEN
      v_files := '[]'::jsonb;
    END;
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
                 'console_lines', jsonb_array_length(v_console),
                 'attachments', v_files,
                 'attachments_refused', jsonb_array_length(v_refs) - jsonb_array_length(v_files))),
    'report:' || coalesce(p_rate_key, 'none'), p_user);
  IF NOT coalesce((v_res->>'accepted')::boolean, false) THEN
    RETURN v_res;
  END IF;
  RETURN jsonb_build_object('accepted', true, 'issue_id', v_res->'issue_id', 'event_id', v_res->'event_id',
                            'attachments', jsonb_array_length(v_files),
                            'attachments_refused', jsonb_array_length(v_refs) - jsonb_array_length(v_files));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_report_submit(jsonb, uuid, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_report_submit(jsonb, uuid, text) TO service_role;
