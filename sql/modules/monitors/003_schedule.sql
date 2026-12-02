-- Module « monitors », schéma 003 : une tâche est en retard quand son HORAIRE
-- est dépassé, pas quand son plus grand écart passé l'est.
--
-- La cadence apprise (plus grand écart observé sur 30 jours) est trop lâche :
-- une tâche quotidienne qui a sauté un jour une fois est tolérée deux jours et
-- demi. L'hôte qui CONNAÎT l'horaire d'une tâche le dit par un crochet
-- facultatif :
--   public.sentinel_host_monitor_schedule()
--     RETURNS TABLE (name text, schedule text, due_at timestamptz)
-- `due_at` : l'instant après lequel l'absence d'une preuve plus récente est un
-- retard (l'hôte y met sa marge). NULL, ou nom absent : la règle apprise
-- s'applique comme avant. Une cadence réglée à la main par un exploitant
-- l'emporte toujours. Le paquet ne sait rien du planificateur de l'hôte.
ALTER TABLE public.sentinel_monitors ADD COLUMN IF NOT EXISTS due_at timestamptz;
ALTER TABLE public.sentinel_monitors ADD COLUMN IF NOT EXISTS schedule text CHECK (schedule IS NULL OR length(schedule) <= 100);

-- La règle, pure : la même que `evaluateMonitor` du paquet.
CREATE OR REPLACE FUNCTION public.sentinel_monitor_state_due(
  p_expected integer, p_tolerance integer,
  p_last_success timestamptz, p_last_failure timestamptz, p_due_at timestamptz, p_now timestamptz)
 RETURNS text
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'public'
AS $function$
  SELECT CASE
    WHEN p_due_at IS NULL THEN public.sentinel_monitor_state(p_expected, p_tolerance, p_last_success, p_last_failure, p_now)
    WHEN p_last_failure IS NOT NULL AND (p_last_success IS NULL OR p_last_failure > p_last_success) THEN 'failed'
    WHEN p_now > p_due_at THEN 'late'
    WHEN p_last_success IS NULL THEN 'unknown'
    ELSE 'ok'
  END
$function$;

CREATE OR REPLACE FUNCTION public.sentinel_monitors_check(p_now timestamptz DEFAULT now())
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  r record;
  m public.sentinel_monitors%ROWTYPE;
  v_state text;
  v_kind text;
  v_checked integer := 0;
  v_opened integer := 0;
  v_has_schedule boolean := to_regprocedure('public.sentinel_host_monitor_schedule()') IS NOT NULL;
BEGIN
  IF NOT coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'monitors'), false) THEN
    RETURN jsonb_build_object('skipped', 'disabled');
  END IF;
  IF to_regprocedure('public.sentinel_host_monitor_proofs()') IS NULL THEN
    RETURN jsonb_build_object('skipped', 'no_host_hook');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_monitors_check'));

  FOR r IN EXECUTE 'SELECT name, last_success_at, last_failure_at, last_error, observed_every_minutes FROM public.sentinel_host_monitor_proofs()' LOOP
    CONTINUE WHEN r.name IS NULL OR r.name !~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,47}$';
    INSERT INTO public.sentinel_monitors AS s (name, expected_every_minutes, tolerance_minutes, last_success_at, last_failure_at, last_error)
    VALUES (r.name, CASE WHEN r.observed_every_minutes IS NOT NULL THEN least(44640, greatest(1, r.observed_every_minutes)) END,
            public.sentinel_monitor_default_tolerance(
              CASE WHEN r.observed_every_minutes IS NOT NULL THEN least(44640, greatest(1, r.observed_every_minutes)) END),
            r.last_success_at, r.last_failure_at, left(r.last_error, 1000))
    ON CONFLICT (name) DO UPDATE
       SET last_success_at = EXCLUDED.last_success_at,
           last_failure_at = EXCLUDED.last_failure_at,
           last_error = EXCLUDED.last_error,
           expected_every_minutes = CASE WHEN s.expected_source = 'manual' THEN s.expected_every_minutes
                                         ELSE coalesce(EXCLUDED.expected_every_minutes, s.expected_every_minutes) END,
           tolerance_minutes = CASE WHEN s.expected_source = 'manual' THEN s.tolerance_minutes
                                    ELSE coalesce(EXCLUDED.tolerance_minutes, s.tolerance_minutes) END;
  END LOOP;

  -- L'horaire de l'hôte, relu à chaque contrôle : un nom qu'il ne rend plus
  -- retombe sur la règle apprise.
  IF v_has_schedule THEN
    EXECUTE 'UPDATE public.sentinel_monitors s
                SET due_at = x.due_at, schedule = x.schedule
               FROM (SELECT m.name, h.due_at, h.schedule
                       FROM public.sentinel_monitors m
                       LEFT JOIN (SELECT DISTINCT ON (name) name, left(schedule, 100) AS schedule, due_at
                                    FROM public.sentinel_host_monitor_schedule()
                                   WHERE name IS NOT NULL ORDER BY name) h ON h.name = m.name) x
              WHERE x.name = s.name
                AND (s.due_at IS DISTINCT FROM x.due_at OR s.schedule IS DISTINCT FROM x.schedule)';
  END IF;

  FOR m IN SELECT * FROM public.sentinel_monitors WHERE enabled ORDER BY name FOR UPDATE LOOP
    v_checked := v_checked + 1;
    v_state := public.sentinel_monitor_state_due(m.expected_every_minutes, m.tolerance_minutes, m.last_success_at, m.last_failure_at,
                 CASE WHEN m.expected_source = 'manual' THEN NULL ELSE m.due_at END, p_now);
    IF v_state IS DISTINCT FROM m.state THEN
      UPDATE public.sentinel_monitors
         SET state = v_state, state_changed_at = p_now,
             ever_red_at = CASE WHEN v_state IN ('late', 'failed') THEN coalesce(ever_red_at, p_now) ELSE ever_red_at END
       WHERE name = m.name
      RETURNING * INTO m;
      IF v_state IN ('late', 'failed') THEN
        v_kind := CASE v_state WHEN 'failed' THEN 'monitor_failed' ELSE 'monitor_missed' END;
        PERFORM public._sentinel_monitor_event(v_kind, m);
        v_opened := v_opened + 1;
      END IF;
    END IF;
    UPDATE public.sentinel_monitors SET checked_at = p_now WHERE name = m.name;
  END LOOP;
  RETURN jsonb_build_object('checked', v_checked, 'opened', v_opened);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_monitors_check(timestamptz) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_monitors_check(timestamptz) TO service_role;

-- Liste (exploitant) : l'horaire et l'échéance en plus.
CREATE OR REPLACE FUNCTION public.sentinel_monitor_list()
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
    'enabled', coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'monitors'), false),
    'monitors', coalesce((
      SELECT jsonb_agg(jsonb_build_object(
               'name', m.name, 'kind', m.kind, 'enabled', m.enabled,
               'expected_every_minutes', m.expected_every_minutes, 'expected_source', m.expected_source,
               'tolerance_minutes', m.tolerance_minutes,
               'schedule', m.schedule, 'due_at', m.due_at,
               'last_success_at', m.last_success_at, 'last_failure_at', m.last_failure_at,
               'last_error', left(m.last_error, 300),
               'state', m.state, 'state_changed_at', m.state_changed_at, 'checked_at', m.checked_at,
               'ever_red_at', m.ever_red_at, 'last_drill_at', m.last_drill_at,
               'last_drill_dispatched', m.last_drill_dispatched,
               'proven', (m.ever_red_at IS NOT NULL OR m.last_drill_dispatched IS TRUE),
               'issue_id', (SELECT i.id FROM public.sentinel_issues i
                             WHERE i.fingerprint IN ('monitor_missed:' || m.name, 'monitor_failed:' || m.name)
                             ORDER BY i.last_seen_at DESC LIMIT 1))
             ORDER BY m.name)
        FROM public.sentinel_monitors m), '[]'::jsonb));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_monitor_list() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_monitor_list() TO authenticated;
