-- Module « monitors », schéma 005 : une tâche AU REPOS est saine, et une
-- tâche RÉTABLIE le prouve (P0-A du mandat de fiabilisation, 2026-11-13).
--
-- Constat du 2026-11-12 : `itunes-previews-fill` passait toutes les 5 minutes
-- sans rien avoir à faire ; n'écrivant de preuve que s'il travaillait, il a
-- été déclaré « muet depuis le 6 novembre ». L'hôte inscrit désormais une
-- preuve à CHAQUE passage, y compris « rien à faire » ; ce schéma distingue :
--   * le dernier passage réussi (`last_success_at`, travail ou repos) — c'est
--     lui qui dit si la tâche tourne ;
--   * le dernier traitement UTILE (`last_work_at`), lu par un crochet
--     facultatif de l'hôte :
--       public.sentinel_host_monitor_work() RETURNS TABLE (name text, last_work_at timestamptz)
--     absent ⇒ la colonne reste vide, rien d'autre ne change.
-- Et quand un moniteur en retard ou en échec repasse « ok » — ce qui n'arrive
-- que sur une preuve de passage RÉUSSI plus récente que l'échec —, le problème
-- `monitor_missed:` / `monitor_failed:` de la tâche se résout, avec la date de
-- la preuve dans l'historique. Rien d'autre ne se résout ainsi.

ALTER TABLE public.sentinel_monitors ADD COLUMN IF NOT EXISTS last_work_at timestamptz;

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
  v_has_work boolean := to_regprocedure('public.sentinel_host_monitor_work()') IS NOT NULL;
  v_prev text;
  v_issue uuid;
  v_closed integer := 0;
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

  -- Le dernier traitement UTILE (005) : une preuve « au repos » dit que la
  -- tâche tourne, pas qu'elle a travaillé. Crochet facultatif.
  IF v_has_work THEN
    EXECUTE 'UPDATE public.sentinel_monitors s
                SET last_work_at = w.last_work_at
               FROM (SELECT DISTINCT ON (name) name, last_work_at
                       FROM public.sentinel_host_monitor_work() WHERE name IS NOT NULL ORDER BY name) w
              WHERE w.name = s.name AND s.last_work_at IS DISTINCT FROM w.last_work_at';
  END IF;

  FOR m IN SELECT * FROM public.sentinel_monitors WHERE enabled ORDER BY name FOR UPDATE LOOP
    v_checked := v_checked + 1;
    v_prev := m.state;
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
      ELSIF v_state = 'ok' AND v_prev IN ('late', 'failed') THEN
        -- Rétabli, et PROUVÉ : une preuve de passage réussi est revenue après
        -- la panne (l'état ne repasse « ok » que sur elle). Le problème de la
        -- tâche se résout ; une panne suivante sera une régression. Jamais un
        -- exercice (`monitor_drill:`), qui se résout lui-même.
        FOR v_issue IN
          SELECT id FROM public.sentinel_issues
           WHERE fingerprint IN ('monitor_missed:' || m.name, 'monitor_failed:' || m.name)
             AND status IN ('unresolved', 'in_progress')
        LOOP
          INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
          SELECT v_issue, status, 'resolved', NULL, 'manual',
                 'Rétabli : preuve de passage revenue le ' || to_char(m.last_success_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC'
            FROM public.sentinel_issues WHERE id = v_issue;
          UPDATE public.sentinel_issues
             SET status = 'resolved', status_changed_at = p_now, status_changed_by = NULL,
                 status_note = 'Rétabli : preuve de passage revenue'
           WHERE id = v_issue;
          v_closed := v_closed + 1;
        END LOOP;
      END IF;
    END IF;
    UPDATE public.sentinel_monitors SET checked_at = p_now WHERE name = m.name;
  END LOOP;
  RETURN jsonb_build_object('checked', v_checked, 'opened', v_opened, 'closed', v_closed);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_monitors_check(timestamptz) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_monitors_check(timestamptz) TO service_role;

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
               'last_work_at', m.last_work_at,
               'idle', (m.last_success_at IS NOT NULL AND m.last_work_at IS NOT NULL AND m.last_success_at > m.last_work_at),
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
