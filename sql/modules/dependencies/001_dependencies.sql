-- Sentinel, module « dependencies » — les échéances des dépendances
-- externes, AVANT qu'elles ne cassent (version 1).
--
-- Une clé d'API qui expire, un quota qui s'épuise, un domaine à renouveler :
-- rien ne lève avant que tout casse. Le registre `sentinel_dependencies`
-- (exploitant) porte, par dépendance, une échéance et/ou un quota ; l'hôte
-- peut fournir l'usage mesuré par un crochet facultatif :
--   public.sentinel_host_dependency_usage()
--     RETURNS TABLE (key text, used numeric, quota numeric)
-- et signaler un REFUS d'un tiers (401/403 : clé révoquée ou expirée) par
-- `sentinel_dependency_refusal(clé, détail)` (service seul).
-- `sentinel_dependencies_check` (chaque jour) ouvre :
--   `dependency_expiry:<clé>:14`, `…:3`, `…:expired` — un problème par palier ;
--   `dependency_quota:<clé>` à 80 % du quota, résolu en dessous ;
-- et un refus ouvre `dependency_refused:<clé>` (urgent), résolu par
-- l'exploitant. Aucune clé ni aucun secret n'est jamais stocké ici.
-- Interrupteur `dependencies`, éteint par défaut.
CREATE TABLE IF NOT EXISTS public.sentinel_dependencies (
  key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_-]{0,39}$'),
  label text NOT NULL CHECK (length(label) BETWEEN 1 AND 120),
  enabled boolean NOT NULL DEFAULT true,
  expires_at timestamptz,
  quota numeric CHECK (quota IS NULL OR quota > 0),
  used numeric CHECK (used IS NULL OR used >= 0),
  usage_source text NOT NULL DEFAULT 'manual' CHECK (usage_source IN ('manual', 'host')),
  note text CHECK (note IS NULL OR length(note) <= 500),
  last_refusal_at timestamptz,
  last_refusal text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid
);
ALTER TABLE public.sentinel_dependencies ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.sentinel_dependencies FROM PUBLIC, anon, authenticated;

-- Un événement de dépendance, par le chemin de tous les autres.
CREATE OR REPLACE FUNCTION public._sentinel_dependency_event(p_fingerprint text, p_code text, p_title text, p_dep public.sentinel_dependencies)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
BEGIN
  PERFORM public.sentinel_ingest(jsonb_build_object(
    'v', 1, 'fingerprint', p_fingerprint, 'occurred_at', now(), 'release', NULL,
    'environment', 'production', 'surface', 'unknown',
    'error', jsonb_build_object('type', 'unknown', 'name', 'Dependency', 'code', p_code, 'message', left(p_title, 1000)),
    'url', NULL, 'claimed_tenant', NULL, 'breadcrumbs', '[]'::jsonb,
    'context', jsonb_build_object('dependency', p_dep.key, 'label', p_dep.label, 'expires_at', p_dep.expires_at,
                                  'quota', p_dep.quota, 'used', p_dep.used)),
    'dependency:' || p_dep.key, NULL);
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_dependency_event(text, text, text, public.sentinel_dependencies) FROM PUBLIC, anon, authenticated;

-- Résoudre un problème ouvert de dépendance (sans auteur : la situation a changé).
CREATE OR REPLACE FUNCTION public._sentinel_dependency_resolve(p_fingerprint text, p_note text)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v public.sentinel_issues%ROWTYPE;
BEGIN
  SELECT * INTO v FROM public.sentinel_issues WHERE fingerprint = p_fingerprint AND status IN ('unresolved', 'in_progress');
  IF NOT FOUND THEN
    RETURN 0;
  END IF;
  UPDATE public.sentinel_issues
     SET status = 'resolved', status_changed_at = now(), status_changed_by = NULL, status_note = p_note
   WHERE id = v.id;
  INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
  VALUES (v.id, v.status, 'resolved', NULL, 'manual', p_note);
  RETURN 1;
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_dependency_resolve(text, text) FROM PUBLIC, anon, authenticated;

-- Le contrôle quotidien (service seul). Rejoué, il ne change rien.
CREATE OR REPLACE FUNCTION public.sentinel_dependencies_check(p_now timestamptz DEFAULT now())
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  d public.sentinel_dependencies%ROWTYPE;
  r record;
  v_days numeric;
  v_step text;
  v_fp text;
  v_opened integer := 0;
  v_resolved integer := 0;
BEGIN
  IF NOT coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'dependencies'), false) THEN
    RETURN jsonb_build_object('skipped', 'disabled');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_dependencies_check'));
  -- L'usage mesuré par l'hôte remplace la saisie pour les clés qu'il connaît.
  IF to_regprocedure('public.sentinel_host_dependency_usage()') IS NOT NULL THEN
    FOR r IN EXECUTE 'SELECT key, used, quota FROM public.sentinel_host_dependency_usage()' LOOP
      UPDATE public.sentinel_dependencies
         SET used = r.used, quota = coalesce(r.quota, quota), usage_source = 'host', updated_at = p_now
       WHERE key = r.key AND (used IS DISTINCT FROM r.used OR quota IS DISTINCT FROM coalesce(r.quota, quota));
    END LOOP;
  END IF;
  FOR d IN SELECT * FROM public.sentinel_dependencies WHERE enabled ORDER BY key LOOP
    v_step := NULL;
    IF d.expires_at IS NOT NULL THEN
      v_days := extract(epoch FROM d.expires_at - p_now) / 86400;
      v_step := CASE WHEN v_days <= 0 THEN 'expired' WHEN v_days <= 3 THEN '3' WHEN v_days <= 14 THEN '14' END;
    END IF;
    -- Un palier dépassé ou une échéance repoussée (clé renouvelée) clôt les
    -- autres paliers encore ouverts.
    FOREACH v_fp IN ARRAY ARRAY['14', '3', 'expired'] LOOP
      IF v_fp IS DISTINCT FROM v_step THEN
        v_resolved := v_resolved + public._sentinel_dependency_resolve('dependency_expiry:' || d.key || ':' || v_fp, 'Échéance changée');
      END IF;
    END LOOP;
    IF d.expires_at IS NOT NULL THEN
      IF v_step IS NOT NULL THEN
        v_fp := 'dependency_expiry:' || d.key || ':' || v_step;
        IF NOT EXISTS (SELECT 1 FROM public.sentinel_issues WHERE fingerprint = v_fp AND status IN ('unresolved', 'in_progress', 'ignored')) THEN
          PERFORM public._sentinel_dependency_event(v_fp, 'DEPENDENCY_EXPIRY',
            CASE v_step WHEN 'expired' THEN d.label || ' : échéance dépassée'
                        ELSE d.label || ' : échéance dans ' || greatest(0, ceil(v_days))::integer || ' jour(s)' END
            || ' (' || to_char(d.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') || ')', d);
          v_opened := v_opened + 1;
        END IF;
      END IF;
    END IF;
    v_fp := 'dependency_quota:' || d.key;
    IF d.quota IS NOT NULL AND d.used IS NOT NULL AND d.used >= 0.8 * d.quota THEN
      IF NOT EXISTS (SELECT 1 FROM public.sentinel_issues WHERE fingerprint = v_fp AND status IN ('unresolved', 'in_progress', 'ignored')) THEN
        PERFORM public._sentinel_dependency_event(v_fp, 'DEPENDENCY_QUOTA',
          d.label || ' : quota consommé à ' || round(100 * d.used / d.quota) || ' % (' || d.used || ' / ' || d.quota || ')', d);
        v_opened := v_opened + 1;
      END IF;
    ELSE
      v_resolved := v_resolved + public._sentinel_dependency_resolve(v_fp, 'Quota redescendu');
    END IF;
  END LOOP;
  RETURN jsonb_build_object('opened', v_opened, 'resolved', v_resolved);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_dependencies_check(timestamptz) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_dependencies_check(timestamptz) TO service_role;

-- Un tiers a refusé la clé (service seul) : 401/403 ne se résout pas en
-- attendant. Une dépendance inconnue du registre est ignorée.
CREATE OR REPLACE FUNCTION public.sentinel_dependency_refusal(p_key text, p_detail text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  d public.sentinel_dependencies%ROWTYPE;
BEGIN
  UPDATE public.sentinel_dependencies
     SET last_refusal_at = now(), last_refusal = left(coalesce(p_detail, ''), 300)
   WHERE key = p_key AND enabled
  RETURNING * INTO d;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.sentinel_issues WHERE fingerprint = 'dependency_refused:' || d.key
                  AND status IN ('unresolved', 'in_progress', 'ignored')) THEN
    PERFORM public._sentinel_dependency_event('dependency_refused:' || d.key, 'DEPENDENCY_REFUSED',
      d.label || ' refuse la clé (' || left(coalesce(p_detail, '?'), 80) || ') : à renouveler', d);
  END IF;
  RETURN true;
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_dependency_refusal(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_dependency_refusal(text, text) TO service_role;

-- Registre (exploitant) : lire, enregistrer. Rien ne s'efface : une
-- dépendance abandonnée se désactive.
CREATE OR REPLACE FUNCTION public.sentinel_dependency_list()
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
    'enabled', coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'dependencies'), false),
    'dependencies', coalesce((SELECT jsonb_agg(to_jsonb(d) - 'updated_by' ORDER BY d.key) FROM public.sentinel_dependencies d), '[]'::jsonb));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_dependency_list() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_dependency_list() TO authenticated;

CREATE OR REPLACE FUNCTION public.sentinel_dependency_save(
  p_key text, p_label text, p_enabled boolean, p_expires_at timestamptz, p_quota numeric, p_used numeric, p_note text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  d public.sentinel_dependencies%ROWTYPE;
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  IF p_key IS NULL OR p_key !~ '^[a-z][a-z0-9_-]{0,39}$' OR p_label IS NULL OR length(btrim(p_label)) = 0 THEN
    RAISE EXCEPTION 'SENTINEL_DEPENDENCY_INVALID' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.sentinel_dependencies AS s (key, label, enabled, expires_at, quota, used, note, updated_at, updated_by)
  VALUES (p_key, btrim(p_label), coalesce(p_enabled, true), p_expires_at, p_quota, p_used, nullif(btrim(coalesce(p_note, '')), ''), now(), auth.uid())
  ON CONFLICT (key) DO UPDATE
     SET label = EXCLUDED.label, enabled = EXCLUDED.enabled, expires_at = EXCLUDED.expires_at,
         quota = EXCLUDED.quota,
         used = CASE WHEN s.usage_source = 'host' THEN s.used ELSE EXCLUDED.used END,
         note = EXCLUDED.note, updated_at = now(), updated_by = auth.uid()
  RETURNING * INTO d;
  RETURN to_jsonb(d) - 'updated_by';
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_dependency_save(text, text, boolean, timestamptz, numeric, numeric, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_dependency_save(text, text, boolean, timestamptz, numeric, numeric, text) TO authenticated;

-- Interrupteurs : `dependencies` rejoint la liste.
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
  IF p_key IS NULL OR p_key NOT IN ('monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions', 'quiet', 'dependencies') OR p_enabled IS NULL THEN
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
            FROM unnest(ARRAY['monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions', 'quiet', 'dependencies']) AS k);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_settings_list() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_settings_list() TO authenticated;
