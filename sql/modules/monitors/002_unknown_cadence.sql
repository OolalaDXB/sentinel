-- Module « monitors », schéma 002 : une cadence INCONNUE reste inconnue.
--
-- `greatest(1, NULL)` vaut 1 en SQL (NULL est ignoré) : une tâche dont l'hôte
-- ne sait pas la cadence (`observed_every_minutes` NULL, une seule preuve)
-- naissait « toutes les minutes », puis passait « muette » deux heures plus
-- tard. Elle naît désormais SANS cadence (état `unknown`) jusqu'à ce que
-- l'hôte en observe une, ou qu'un exploitant la règle. Seule la fonction de
-- découverte change ; rien n'est réécrit dans les lignes existantes.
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

  FOR m IN SELECT * FROM public.sentinel_monitors WHERE enabled ORDER BY name FOR UPDATE LOOP
    v_checked := v_checked + 1;
    v_state := public.sentinel_monitor_state(m.expected_every_minutes, m.tolerance_minutes, m.last_success_at, m.last_failure_at, p_now);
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
