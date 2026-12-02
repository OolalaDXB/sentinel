-- Module « guard », schéma 003 : une violation corrigée se RÉSOUT seule
-- (décision du 2026-11-27).
--
-- Le schéma 001 marquait « absente depuis » une violation disparue d'un
-- passage qui avait évalué son invariant, et la laissait non résolue : un
-- humain devait confirmer. Constat : `demo_rebuild` (I4), corrigée dans la
-- même PR par une garde déclarée, restait ouverte après un passage vert.
-- Désormais, absente d'un passage où SON invariant a RÉUSSI, elle est résolue,
-- avec le passage dans l'historique et le commit comme version de résolution.
-- Le reste ne change pas : invariant encore en échec ou non évalué ⇒ « absente
-- depuis » seulement ; revenue ⇒ régression alertée.

CREATE OR REPLACE FUNCTION public.sentinel_guard_ingest(p_run jsonb, p_evidence jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_key text := nullif(btrim(p_run->>'run_key'), '');
  v_exit integer;
  v_verdict text;
  v_run uuid;
  v_inv jsonb := '{}'::jsonb;
  v_ran text[] := '{}';
  inv jsonb;
  msg text;
  v_fp text;
  st public.sentinel_guard_finding_states%ROWTYPE;
  v_issue_status text;
  v_res jsonb;
  v_new integer := 0;
  v_returned integer := 0;
  v_absent integer := 0;
  v_resolved integer := 0;
  v_count integer := 0;
  v_prev_status text;
  v_stale jsonb;
  v_in_effect jsonb;
BEGIN
  BEGIN
    v_exit := (p_run->>'exit_code')::integer;
  EXCEPTION WHEN OTHERS THEN
    v_exit := NULL;
  END;
  IF v_key IS NULL OR length(v_key) > 120 OR v_exit IS NULL OR v_exit NOT IN (0, 1, 2) THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'RUN_INVALID');
  END IF;
  IF EXISTS (SELECT 1 FROM public.sentinel_guard_runs WHERE run_key = v_key) THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'ALREADY_RECEIVED');
  END IF;
  SELECT status INTO v_prev_status FROM public.sentinel_guard_runs ORDER BY seq DESC LIMIT 1;

  -- Un passage en erreur : ni rapport, ni verdict, jamais un succès.
  IF v_exit = 2 THEN
    IF p_evidence IS NOT NULL THEN
      RETURN jsonb_build_object('accepted', false, 'reason', 'ERROR_RUN_HAS_EVIDENCE');
    END IF;
    INSERT INTO public.sentinel_guard_runs (run_key, status, verdict, exit_code, run_url, event)
    VALUES (v_key, 'error', NULL, 2, nullif(p_run->>'run_url', ''), left(nullif(p_run->>'event', ''), 40))
    RETURNING id INTO v_run;
    RETURN jsonb_build_object('accepted', true, 'run_id', v_run, 'status', 'error');
  END IF;

  IF p_evidence IS NULL OR jsonb_typeof(p_evidence) <> 'object'
     OR (p_evidence->>'format') IS DISTINCT FROM 'rls-guard-evidence/1' THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'FORMAT_INVALID');
  END IF;
  IF length(p_evidence::text) > 2 * 1024 * 1024 THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'TOO_LARGE');
  END IF;
  v_verdict := p_evidence->>'verdict';
  IF v_verdict IS NULL OR v_verdict NOT IN ('pass', 'block') THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'VERDICT_INVALID');
  END IF;
  -- Le code de sortie et le verdict disent la même chose, sinon rien n'entre.
  IF (v_exit = 0) <> (v_verdict = 'pass') THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'VERDICT_EXIT_MISMATCH');
  END IF;
  IF jsonb_typeof(p_evidence->'invariants') IS DISTINCT FROM 'array' THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'INVARIANTS_INVALID');
  END IF;
  FOR inv IN SELECT * FROM jsonb_array_elements(p_evidence->'invariants') LOOP
    IF (inv->>'id') IS NULL OR (inv->>'id') NOT IN ('I1', 'I2', 'I3', 'I4', 'STATE', 'COVERAGE', 'EXCEPTIONS')
       OR (inv->>'status') IS NULL OR (inv->>'status') NOT IN ('pass', 'fail', 'not-run')
       OR v_inv ? (inv->>'id')
       OR (jsonb_typeof(inv->'violations') IS DISTINCT FROM 'array')
       OR ((inv->>'status') = 'fail') <> (jsonb_array_length(inv->'violations') > 0) THEN
      RETURN jsonb_build_object('accepted', false, 'reason', 'INVARIANTS_INVALID');
    END IF;
    v_inv := v_inv || jsonb_build_object(inv->>'id', inv->>'status');
    IF (inv->>'status') IN ('pass', 'fail') THEN v_ran := v_ran || (inv->>'id'); END IF;
  END LOOP;
  -- Un verdict « pass » avec un invariant en échec : incohérent, refusé.
  IF v_verdict = 'pass' AND EXISTS (SELECT 1 FROM jsonb_each_text(v_inv) WHERE value = 'fail') THEN
    RETURN jsonb_build_object('accepted', false, 'reason', 'VERDICT_INCONSISTENT');
  END IF;

  v_stale := CASE WHEN jsonb_typeof(p_evidence#>'{exceptions,stale}') = 'array' THEN p_evidence#>'{exceptions,stale}' ELSE '[]'::jsonb END;
  v_in_effect := CASE WHEN jsonb_typeof(p_evidence#>'{exceptions,in_effect}') = 'array' THEN p_evidence#>'{exceptions,in_effect}' ELSE '[]'::jsonb END;

  INSERT INTO public.sentinel_guard_runs (run_key, status, verdict, exit_code, run_url, event, commit_sha, config_hash,
                                          tool_version, postgres_version, generated_at, invariants,
                                          exceptions_in_effect, exceptions_stale, exceptions)
  VALUES (v_key, v_verdict, v_verdict, v_exit, nullif(p_run->>'run_url', ''), left(nullif(p_run->>'event', ''), 40),
          lower(nullif(p_evidence->>'commit_sha', '')), left(p_evidence->>'config_hash', 128),
          left(p_evidence->>'tool_version', 40), left(p_evidence->>'postgres_server_version', 80),
          CASE WHEN (p_evidence->>'generated_at') ~ '^\d{4}-\d{2}-\d{2}T' THEN (p_evidence->>'generated_at')::timestamptz END,
          v_inv, jsonb_array_length(v_in_effect), jsonb_array_length(v_stale),
          jsonb_build_object('in_effect', v_in_effect, 'stale', v_stale))
  RETURNING id INTO v_run;

  -- Les violations de ce passage.
  FOR inv IN SELECT * FROM jsonb_array_elements(p_evidence->'invariants') LOOP
    FOR msg IN SELECT left(x, 2000) FROM jsonb_array_elements_text(inv->'violations') AS x WHERE length(btrim(x)) > 0 LOOP
      v_fp := public.sentinel_guard_fingerprint(inv->>'id', msg);
      CONTINUE WHEN EXISTS (SELECT 1 FROM public.sentinel_guard_findings f WHERE f.run_id = v_run AND f.fingerprint = v_fp);
      INSERT INTO public.sentinel_guard_findings (run_id, fingerprint, invariant, message) VALUES (v_run, v_fp, inv->>'id', msg);
      v_count := v_count + 1;
      SELECT * INTO st FROM public.sentinel_guard_finding_states WHERE fingerprint = v_fp FOR UPDATE;
      v_issue_status := (SELECT i.status FROM public.sentinel_issues i WHERE i.id = st.issue_id);
      IF st.fingerprint IS NULL OR st.absent_since_run_id IS NOT NULL OR v_issue_status = 'resolved' THEN
        v_res := public.sentinel_ingest(jsonb_build_object(
          'v', 1, 'fingerprint', v_fp, 'occurred_at', now(), 'release', left(p_evidence->>'commit_sha', 12),
          'environment', 'production', 'surface', 'unknown',
          'error', jsonb_build_object('type', 'permission_denied', 'name', 'GuardFinding',
                     'message', left('RLS Guard ' || (inv->>'id') || ' : ' || msg, 1000), 'code', 'GUARD_' || (inv->>'id')),
          'url', NULL, 'claimed_tenant', NULL, 'breadcrumbs', '[]'::jsonb,
          'context', jsonb_build_object('invariant', inv->>'id', 'run_key', v_key, 'verdict', v_verdict)),
          'guard:' || v_key, NULL);
        IF st.fingerprint IS NULL THEN v_new := v_new + 1; ELSE v_returned := v_returned + 1; END IF;
      END IF;
      INSERT INTO public.sentinel_guard_finding_states AS s (fingerprint, invariant, message, first_run_id, last_seen_run_id, absent_since_run_id, issue_id)
      VALUES (v_fp, inv->>'id', msg, v_run, v_run, NULL, (SELECT id FROM public.sentinel_issues WHERE fingerprint = v_fp))
      ON CONFLICT (fingerprint) DO UPDATE
         SET message = EXCLUDED.message, last_seen_run_id = v_run, absent_since_run_id = NULL,
             issue_id = coalesce(EXCLUDED.issue_id, s.issue_id);
    END LOOP;
  END LOOP;

  -- Absentes : seulement si leur invariant a été ÉVALUÉ par ce passage.
  UPDATE public.sentinel_guard_finding_states
     SET absent_since_run_id = v_run
   WHERE last_seen_run_id <> v_run AND absent_since_run_id IS NULL AND invariant = ANY (v_ran);
  GET DIAGNOSTICS v_absent = ROW_COUNT;

  -- Absente d'un passage où SON invariant a RÉUSSI : la violation est corrigée,
  -- le problème se résout d'office, passage noté dans l'historique (décision
  -- du 2026-11-27). Revenue plus tard, c'est une régression, donc alertée.
  -- Un invariant encore en échec (autres violations) ou non évalué ne résout
  -- rien : la violation reste « absente depuis ».
  FOR st IN SELECT s.* FROM public.sentinel_guard_finding_states s
              JOIN public.sentinel_issues i ON i.id = s.issue_id
             WHERE s.absent_since_run_id IS NOT NULL AND s.last_seen_run_id <> v_run
               AND v_inv->>s.invariant = 'pass'
               AND i.status IN ('unresolved', 'in_progress') LOOP
    v_issue_status := (SELECT i.status FROM public.sentinel_issues i WHERE i.id = st.issue_id FOR UPDATE);
    UPDATE public.sentinel_issues
       SET status = 'resolved', status_changed_at = now(), status_changed_by = NULL,
           status_note = left('Absente d''un passage vert de RLS Guard (' || v_key || ')', 500),
           resolved_release = left(nullif(p_evidence->>'commit_sha', ''), 12)
     WHERE id = st.issue_id;
    INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
    VALUES (st.issue_id, v_issue_status, 'resolved', NULL, 'manual',
            left('Absente d''un passage vert de RLS Guard (' || v_key || ')', 500));
    v_resolved := v_resolved + 1;
  END LOOP;

  UPDATE public.sentinel_guard_runs SET findings_count = v_count WHERE id = v_run;

  -- Bloquant : une alerte si le passage apporte du nouveau ou succède à un passage non bloquant.
  IF v_verdict = 'block' AND (v_new + v_returned > 0 OR v_prev_status IS DISTINCT FROM 'block') THEN
    BEGIN
      PERFORM public.sentinel_host_alert('guard_block', NULL, jsonb_build_object(
        'run_key', v_key, 'run_url', p_run->>'run_url', 'commit_sha', p_evidence->>'commit_sha',
        'findings', v_count, 'new_findings', v_new, 'returned_findings', v_returned,
        'invariants', v_inv, 'exceptions_stale', jsonb_array_length(v_stale)));
    EXCEPTION WHEN OTHERS THEN
      NULL;  -- Une alerte ratée ne fait pas perdre le passage.
    END;
  END IF;

  RETURN jsonb_build_object('accepted', true, 'run_id', v_run, 'status', v_verdict, 'findings', v_count,
    'new', v_new, 'returned', v_returned, 'absent', v_absent, 'resolved', v_resolved, 'stale_exceptions', jsonb_array_length(v_stale));
END;
$function$;
