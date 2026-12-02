-- Sentinel, module « findings » — les règles de données de l'hôte entrent
-- dans le même tri que les erreurs (version 1).
--
-- Un contrôle de données (stock = somme des emplacements, totaux de facture…)
-- tenait sa propre page et son propre cycle. L'hôte rend ses constats OUVERTS
-- par un crochet :
--   public.sentinel_host_findings()
--     RETURNS TABLE (key text, source text, title text, acknowledged boolean, note text)
-- et `sentinel_findings_sync` (service seul) les tient égaux aux problèmes
-- `finding:<source>:<clé>` : nouveau ⇒ un problème ; accusé chez l'hôte ⇒
-- problème IGNORÉ avec la note ; accusé retiré ⇒ rouvert ; disparu ⇒ RÉSOLU ;
-- revenu ⇒ régression. L'hôte décide du canal d'alerte (il en a souvent un).
-- Interrupteur `findings`, éteint par défaut.
CREATE OR REPLACE FUNCTION public._sentinel_set_status(p_issue uuid, p_to text, p_note text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_from text;
BEGIN
  SELECT status INTO v_from FROM public.sentinel_issues WHERE id = p_issue FOR UPDATE;
  IF v_from IS NULL OR v_from = p_to THEN
    RETURN;
  END IF;
  UPDATE public.sentinel_issues
     SET status = p_to, status_changed_at = now(), status_changed_by = NULL, status_note = left(p_note, 500)
   WHERE id = p_issue;
  INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
  VALUES (p_issue, v_from, p_to, NULL, 'manual', left(p_note, 500));
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_set_status(uuid, text, text) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.sentinel_findings_sync()
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  f record;
  v_fp text;
  v_issue public.sentinel_issues%ROWTYPE;
  v_seen text[] := ARRAY[]::text[];
  v_opened integer := 0;
  v_ignored integer := 0;
  v_reopened integer := 0;
  v_resolved integer := 0;
BEGIN
  IF NOT coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'findings'), false) THEN
    RETURN jsonb_build_object('skipped', 'disabled');
  END IF;
  IF to_regprocedure('public.sentinel_host_findings()') IS NULL THEN
    RETURN jsonb_build_object('skipped', 'no_host_hook');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_findings_sync'));
  FOR f IN EXECUTE 'SELECT key, source, title, acknowledged, note FROM public.sentinel_host_findings()
                     WHERE key IS NOT NULL AND source ~ ''^[a-z][a-z0-9_]{0,19}$''' LOOP
    v_fp := 'finding:' || f.source || ':' || CASE WHEN length(f.key) <= 64 THEN f.key ELSE md5(f.key) END;
    v_seen := v_seen || v_fp;
    SELECT * INTO v_issue FROM public.sentinel_issues WHERE fingerprint = v_fp;
    IF v_issue.id IS NULL OR v_issue.status = 'resolved' THEN
      PERFORM public.sentinel_ingest(jsonb_build_object(
        'v', 1, 'fingerprint', v_fp, 'occurred_at', now(), 'release', NULL,
        'environment', 'production', 'surface', 'unknown',
        'error', jsonb_build_object('type', 'unknown', 'name', 'Finding', 'code', 'DATA_FINDING',
                                    'message', left(coalesce(f.title, f.key), 1000)),
        'url', NULL, 'claimed_tenant', NULL, 'breadcrumbs', '[]'::jsonb,
        'context', jsonb_build_object('source', f.source, 'key', f.key)),
        'finding:' || f.source, NULL);
      v_opened := v_opened + 1;
      SELECT * INTO v_issue FROM public.sentinel_issues WHERE fingerprint = v_fp;
    END IF;
    IF coalesce(f.acknowledged, false) AND v_issue.status IN ('unresolved', 'in_progress') THEN
      PERFORM public._sentinel_set_status(v_issue.id, 'ignored', 'Accusé chez l''hôte : ' || coalesce(f.note, '—'));
      v_ignored := v_ignored + 1;
    ELSIF NOT coalesce(f.acknowledged, false) AND v_issue.status = 'ignored' THEN
      PERFORM public._sentinel_set_status(v_issue.id, 'unresolved', 'Accusé retiré chez l''hôte');
      v_reopened := v_reopened + 1;
    END IF;
  END LOOP;
  FOR v_issue IN SELECT * FROM public.sentinel_issues
                  WHERE fingerprint LIKE 'finding:%' AND status <> 'resolved' AND NOT fingerprint = ANY (v_seen) LOOP
    PERFORM public._sentinel_set_status(v_issue.id, 'resolved', 'Constat résolu chez l''hôte');
    v_resolved := v_resolved + 1;
  END LOOP;
  RETURN jsonb_build_object('findings', cardinality(v_seen), 'opened', v_opened, 'ignored', v_ignored,
                            'reopened', v_reopened, 'resolved', v_resolved);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_findings_sync() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_findings_sync() TO service_role;

-- Interrupteurs : `findings` rejoint la liste.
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
  IF p_key IS NULL OR p_key NOT IN ('monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions', 'quiet', 'dependencies', 'findings') OR p_enabled IS NULL THEN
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
            FROM unnest(ARRAY['monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions', 'quiet', 'dependencies', 'findings']) AS k);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_settings_list() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_settings_list() TO authenticated;
