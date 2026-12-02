-- Sentinel, module « quiet » — le silence métier devient un problème
-- (version 1).
--
-- Une erreur se voit ; une activité qui s'arrête, non. L'hôte compte, par
-- jour, ce qui DEVRAIT arriver (commandes, e-mails partis, réceptions…), par
-- signal et par périmètre, par un crochet :
--   public.sentinel_host_activity_counts(p_from date, p_to date)
--     RETURNS TABLE (signal text, scope text, day date, n integer)
-- (un jour absent compte zéro). Pour chaque couple, le module compte les jours
-- PLEINS sans événement jusqu'à la veille de `p_today`, et ce qu'on en
-- attendait : la moyenne du même jour de semaine sur les huit semaines
-- d'avant. Silence anormal = attendu ≥ 3 (sous Poisson, aucun événement a
-- moins de 5 % de chances), et jamais sur moins de quatre semaines
-- d'historique. Le PASSAGE ouvre UN problème `quiet:<signal>:<périmètre>` ;
-- l'activité revenue le RÉSOUT. Aucune donnée personnelle : des comptes.
-- Interrupteur `quiet`, éteint par défaut. Contrôle : service seul.
CREATE TABLE IF NOT EXISTS public.sentinel_quiet_state (
  signal text NOT NULL CHECK (signal ~ '^[a-z][a-z0-9_]{0,39}$'),
  scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 80),
  quiet boolean NOT NULL,
  silent_days integer NOT NULL,
  expected numeric NOT NULL,
  since timestamptz NOT NULL DEFAULT now(),
  checked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (signal, scope)
);
ALTER TABLE public.sentinel_quiet_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.sentinel_quiet_state FROM PUBLIC, anon, authenticated;

-- La règle, pure : jours pleins sans événement et attendu, à partir des comptes.
-- `p_counts` : {"jjjj-mm-jj": n, …} d'UN couple ; rend {silent_days, expected, history_days, quiet}.
CREATE OR REPLACE FUNCTION public.sentinel_quiet_eval(p_counts jsonb, p_today date)
 RETURNS jsonb
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
DECLARE
  v_first date;
  v_day date := p_today - 1;
  v_k integer := 0;
  v_expected numeric := 0;
  v_avg numeric;
  w integer;
  v_sum numeric;
  v_weeks integer;
BEGIN
  SELECT min(k::date) INTO v_first FROM jsonb_each_text(coalesce(p_counts, '{}'::jsonb)) e(k, v) WHERE v::integer > 0;
  IF v_first IS NULL OR v_first > p_today - 28 THEN
    RETURN jsonb_build_object('silent_days', 0, 'expected', 0, 'history_days', coalesce(p_today - v_first, 0), 'quiet', false);
  END IF;
  WHILE v_k < 56 AND coalesce((p_counts->>v_day::text)::integer, 0) = 0 AND v_day >= v_first LOOP
    v_sum := 0; v_weeks := 0;
    FOR w IN 1..8 LOOP
      EXIT WHEN v_day - 7 * w < v_first;
      v_sum := v_sum + coalesce((p_counts->>(v_day - 7 * w)::text)::integer, 0);
      v_weeks := v_weeks + 1;
    END LOOP;
    v_avg := CASE WHEN v_weeks >= 4 THEN v_sum / v_weeks ELSE 0 END;
    v_expected := v_expected + v_avg;
    v_k := v_k + 1;
    v_day := v_day - 1;
  END LOOP;
  RETURN jsonb_build_object('silent_days', v_k, 'expected', round(v_expected, 2), 'history_days', p_today - v_first,
                            'quiet', v_k > 0 AND v_expected >= 3);
END;
$function$;

-- Le contrôle (service seul, planifié par l'hôte, une fois par jour). Rejoué,
-- il ne change rien.
CREATE OR REPLACE FUNCTION public.sentinel_quiet_check(p_today date DEFAULT (now() AT TIME ZONE 'UTC')::date)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  r record;
  v_counts jsonb;
  v_eval jsonb;
  v_quiet boolean;
  v_issue public.sentinel_issues%ROWTYPE;
  v_fp text;
  v_opened integer := 0;
  v_resolved integer := 0;
  v_pairs integer := 0;
BEGIN
  IF NOT coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'quiet'), false) THEN
    RETURN jsonb_build_object('skipped', 'disabled');
  END IF;
  IF to_regprocedure('public.sentinel_host_activity_counts(date,date)') IS NULL THEN
    RETURN jsonb_build_object('skipped', 'no_host_hook');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_quiet_check'));
  FOR r IN EXECUTE
    'SELECT signal, scope, jsonb_object_agg(day::text, n) AS counts
       FROM (SELECT signal, left(scope, 80) AS scope, day, sum(n)::integer AS n
               FROM public.sentinel_host_activity_counts($1, $2)
              WHERE signal ~ ''^[a-z][a-z0-9_]{0,39}$'' AND scope IS NOT NULL AND scope <> '''' AND n > 0
              GROUP BY 1, 2, 3) c
      GROUP BY signal, scope'
    USING p_today - 120, p_today - 1
  LOOP
    v_pairs := v_pairs + 1;
    v_eval := public.sentinel_quiet_eval(r.counts, p_today);
    v_quiet := (v_eval->>'quiet')::boolean;
    INSERT INTO public.sentinel_quiet_state AS s (signal, scope, quiet, silent_days, expected, since, checked_at)
    VALUES (r.signal, r.scope, v_quiet, (v_eval->>'silent_days')::integer, (v_eval->>'expected')::numeric, now(), now())
    ON CONFLICT (signal, scope) DO UPDATE
       SET silent_days = EXCLUDED.silent_days, expected = EXCLUDED.expected, checked_at = now(),
           since = CASE WHEN s.quiet = EXCLUDED.quiet THEN s.since ELSE now() END,
           quiet = EXCLUDED.quiet;
    v_fp := 'quiet:' || r.signal || ':' || r.scope;
    SELECT * INTO v_issue FROM public.sentinel_issues WHERE fingerprint = v_fp;
    IF v_quiet AND (v_issue.id IS NULL OR v_issue.status = 'resolved') THEN
      PERFORM public.sentinel_ingest(jsonb_build_object(
        'v', 1, 'fingerprint', v_fp, 'occurred_at', now(), 'release', NULL,
        'environment', 'production', 'surface', 'unknown',
        'error', jsonb_build_object('type', 'unknown', 'name', 'Silence', 'code', 'BUSINESS_QUIET',
          'message', 'Silence inhabituel : aucun « ' || r.signal || ' » depuis ' || (v_eval->>'silent_days') || ' jour(s) ('
                     || r.scope || '), environ ' || (v_eval->>'expected') || ' attendu(s)'),
        'url', NULL, 'claimed_tenant', NULL, 'breadcrumbs', '[]'::jsonb,
        'context', jsonb_build_object('signal', r.signal, 'scope', r.scope) || v_eval),
        'quiet:' || r.signal, NULL);
      v_opened := v_opened + 1;
    ELSIF NOT v_quiet AND (v_eval->>'silent_days')::integer = 0
          AND v_issue.id IS NOT NULL AND v_issue.status IN ('unresolved', 'in_progress') THEN
      UPDATE public.sentinel_issues
         SET status = 'resolved', status_changed_at = now(), status_changed_by = NULL, status_note = 'Activité revenue'
       WHERE id = v_issue.id;
      INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
      VALUES (v_issue.id, v_issue.status, 'resolved', NULL, 'manual', 'Activité revenue');
      v_resolved := v_resolved + 1;
    END IF;
  END LOOP;
  RETURN jsonb_build_object('pairs', v_pairs, 'opened', v_opened, 'resolved', v_resolved);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_quiet_check(date) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_quiet_check(date) TO service_role;

-- Lecture (exploitant).
CREATE OR REPLACE FUNCTION public.sentinel_quiet_status()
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
    'enabled', coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'quiet'), false),
    'signals', coalesce((SELECT jsonb_agg(jsonb_build_object(
      'signal', s.signal, 'scope', s.scope, 'quiet', s.quiet, 'silent_days', s.silent_days,
      'expected', s.expected, 'since', s.since, 'checked_at', s.checked_at) ORDER BY s.quiet DESC, s.signal, s.scope)
      FROM public.sentinel_quiet_state s), '[]'::jsonb));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_quiet_status() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_quiet_status() TO authenticated;

-- Interrupteurs : `quiet` rejoint la liste.
CREATE OR REPLACE FUNCTION public.sentinel_setting_set(p_key text, p_enabled boolean)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  IF p_key IS NULL OR p_key NOT IN ('monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions', 'quiet') OR p_enabled IS NULL THEN
    RAISE EXCEPTION 'SENTINEL_SETTING_INVALID' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.sentinel_settings (key, enabled, updated_at, updated_by)
  VALUES (p_key, p_enabled, now(), auth.uid())
  ON CONFLICT (key) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now(), updated_by = auth.uid();
  RETURN p_enabled;
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_setting_set(text, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_setting_set(text, boolean) TO authenticated;

CREATE OR REPLACE FUNCTION public.sentinel_settings_list()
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
  RETURN (SELECT jsonb_object_agg(k, coalesce((SELECT enabled FROM public.sentinel_settings s WHERE s.key = k), false))
            FROM unnest(ARRAY['monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions', 'quiet']) AS k);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_settings_list() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_settings_list() TO authenticated;
