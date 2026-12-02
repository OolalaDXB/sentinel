-- Sentinel, module « versions » — aucune divergence entre ce que le dépôt
-- dit et ce qui tourne (version 1).
--
-- Trois composants, comparés à la DERNIÈRE description du dépôt (manifeste,
-- envoyé par l'intégration continue de l'hôte à chaque fusion) :
--   - `site`       : la version du site = le commit du manifeste (12 premiers
--     caractères), enregistrée par son build (`sentinel_releases`, schéma 003) ;
--   - `migrations` : chaque migration du dépôt est posée, et rien de posé
--     n'est inconnu du dépôt — lu par un crochet de l'hôte :
--       public.sentinel_host_applied_migrations() RETURNS TABLE (version text)
--   - `functions`  : chaque fonction serveur déployée porte l'empreinte de son
--     code dans le dépôt (inscrite par le déploiement de l'hôte).
-- Le manifeste peut fixer une version de départ (`since_version`) : les
-- migrations plus anciennes ne sont comparées d'aucun côté.
-- Un écart qui dure plus que la marge (60 minutes par défaut après le
-- manifeste) ouvre UN problème `version_drift:<composant>` ; l'alignement
-- revenu le RÉSOUT (un écart suivant est une régression, donc une alerte).
-- Interrupteur `versions`, éteint par défaut. Écriture : service seul.
CREATE TABLE IF NOT EXISTS public.sentinel_version_manifests (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{7,40}$'),
  received_at timestamptz NOT NULL DEFAULT now(),
  migrations text[] NOT NULL CHECK (cardinality(migrations) <= 5000),
  functions jsonb NOT NULL CHECK (jsonb_typeof(functions) = 'object'),
  -- Les migrations ne se comparent qu'à partir de cette version : un
  -- historique ancien inscrit autrement ne doit pas rougir pour toujours.
  since_version text CHECK (since_version IS NULL OR since_version ~ '^[0-9]{14}$')
);
CREATE TABLE IF NOT EXISTS public.sentinel_function_deploys (
  name text PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
  code_hash text NOT NULL CHECK (code_hash ~ '^[0-9a-f]{16,64}$'),
  commit_sha text CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{7,40}$'),
  source text NOT NULL CHECK (source IN ('deploy', 'assumed')),
  deployed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS public.sentinel_version_state (
  component text PRIMARY KEY CHECK (component IN ('site', 'migrations', 'functions')),
  aligned boolean NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  manifest_id bigint,
  since timestamptz NOT NULL DEFAULT now(),
  checked_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.sentinel_version_manifests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_function_deploys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sentinel_version_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.sentinel_version_manifests, public.sentinel_function_deploys, public.sentinel_version_state
  FROM PUBLIC, anon, authenticated;

-- Le dépôt décrit ce qui doit tourner (service seul). `p_assume_deployed` :
-- au premier manifeste, une fonction sans déploiement connu est présumée à
-- jour (inscrite `assumed`) — à ne demander que quand l'hôte l'a vérifié.
CREATE OR REPLACE FUNCTION public.sentinel_version_manifest_record(
  p_commit text, p_migrations text[], p_functions jsonb, p_assume_deployed boolean DEFAULT false, p_since text DEFAULT NULL)
 RETURNS bigint
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_id bigint;
BEGIN
  IF p_commit IS NULL OR p_commit !~ '^[0-9a-f]{7,40}$' OR p_migrations IS NULL
     OR p_functions IS NULL OR jsonb_typeof(p_functions) <> 'object'
     OR (p_since IS NOT NULL AND p_since !~ '^[0-9]{14}$') THEN
    RAISE EXCEPTION 'SENTINEL_MANIFEST_INVALID' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_each_text(p_functions) f
              WHERE f.key !~ '^[a-z0-9][a-z0-9_-]{0,62}$' OR f.value !~ '^[0-9a-f]{16,64}$') THEN
    RAISE EXCEPTION 'SENTINEL_MANIFEST_INVALID' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.sentinel_version_manifests (commit_sha, migrations, functions, since_version)
  VALUES (lower(p_commit), p_migrations, p_functions, p_since)
  RETURNING id INTO v_id;
  IF coalesce(p_assume_deployed, false) THEN
    INSERT INTO public.sentinel_function_deploys (name, code_hash, commit_sha, source)
    SELECT f.key, f.value, lower(p_commit), 'assumed' FROM jsonb_each_text(p_functions) f
    ON CONFLICT (name) DO NOTHING;
  END IF;
  RETURN v_id;
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_version_manifest_record(text, text[], jsonb, boolean, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_version_manifest_record(text, text[], jsonb, boolean, text) TO service_role;

-- Le déploiement dit ce qu'il a déployé (service seul) : seules les fonctions
-- déployées AVEC SUCCÈS.
CREATE OR REPLACE FUNCTION public.sentinel_function_deploy_record(p_commit text, p_functions jsonb)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_n integer;
BEGIN
  IF p_commit IS NULL OR p_commit !~ '^[0-9a-f]{7,40}$' OR p_functions IS NULL OR jsonb_typeof(p_functions) <> 'object'
     OR EXISTS (SELECT 1 FROM jsonb_each_text(p_functions) f
                 WHERE f.key !~ '^[a-z0-9][a-z0-9_-]{0,62}$' OR f.value !~ '^[0-9a-f]{16,64}$') THEN
    RAISE EXCEPTION 'SENTINEL_DEPLOY_INVALID' USING ERRCODE = '22023';
  END IF;
  WITH up AS (
    INSERT INTO public.sentinel_function_deploys AS d (name, code_hash, commit_sha, source, deployed_at)
    SELECT f.key, f.value, lower(p_commit), 'deploy', now() FROM jsonb_each_text(p_functions) f
    ON CONFLICT (name) DO UPDATE
       SET code_hash = EXCLUDED.code_hash, commit_sha = EXCLUDED.commit_sha, source = 'deploy', deployed_at = now()
    RETURNING 1)
  SELECT count(*) INTO v_n FROM up;
  RETURN v_n;
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_function_deploy_record(text, jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_function_deploy_record(text, jsonb) TO service_role;

-- Les écarts, sans rien écrire.
CREATE OR REPLACE FUNCTION public._sentinel_version_diff(p_manifest public.sentinel_version_manifests)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_applied text[];
  v_missing text[];
  v_unknown text[];
  v_behind jsonb;
  v_site boolean;
BEGIN
  v_site := EXISTS (SELECT 1 FROM public.sentinel_releases r WHERE r.release = left(p_manifest.commit_sha, 12));
  IF to_regprocedure('public.sentinel_host_applied_migrations()') IS NOT NULL THEN
    EXECUTE 'SELECT coalesce(array_agg(version), ARRAY[]::text[]) FROM public.sentinel_host_applied_migrations()' INTO v_applied;
    v_missing := ARRAY(SELECT x FROM unnest(p_manifest.migrations) x
                        WHERE NOT x = ANY (v_applied) AND x >= coalesce(p_manifest.since_version, '') ORDER BY x);
    v_unknown := ARRAY(SELECT x FROM unnest(v_applied) x
                        WHERE NOT x = ANY (p_manifest.migrations) AND x >= coalesce(p_manifest.since_version, '') ORDER BY x);
  END IF;
  SELECT coalesce(jsonb_agg(jsonb_build_object('name', f.key, 'expected', f.value, 'deployed', d.code_hash) ORDER BY f.key), '[]'::jsonb)
    INTO v_behind
    FROM jsonb_each_text(p_manifest.functions) f
    LEFT JOIN public.sentinel_function_deploys d ON d.name = f.key
   WHERE d.code_hash IS DISTINCT FROM f.value;
  RETURN jsonb_build_object(
    'site', jsonb_build_object('aligned', v_site, 'expected', left(p_manifest.commit_sha, 12)),
    'migrations', jsonb_build_object(
      'aligned', v_applied IS NOT NULL AND cardinality(v_missing) = 0 AND cardinality(v_unknown) = 0,
      'readable', v_applied IS NOT NULL,
      'missing', to_jsonb(coalesce(v_missing, ARRAY[]::text[])),
      'unknown', to_jsonb(coalesce(v_unknown, ARRAY[]::text[]))),
    'functions', jsonb_build_object('aligned', jsonb_array_length(v_behind) = 0, 'behind', v_behind));
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_version_diff(public.sentinel_version_manifests) FROM PUBLIC, anon, authenticated;

-- Le contrôle (service seul, planifié par l'hôte). Rejoué, il ne change rien.
CREATE OR REPLACE FUNCTION public.sentinel_version_check(p_now timestamptz DEFAULT now(), p_grace_minutes integer DEFAULT 60)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  m public.sentinel_version_manifests%ROWTYPE;
  v_diff jsonb;
  c text;
  v_aligned boolean;
  v_prev public.sentinel_version_state%ROWTYPE;
  v_issue public.sentinel_issues%ROWTYPE;
  v_title text;
  v_opened integer := 0;
  v_resolved integer := 0;
BEGIN
  IF NOT coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'versions'), false) THEN
    RETURN jsonb_build_object('skipped', 'disabled');
  END IF;
  SELECT * INTO m FROM public.sentinel_version_manifests ORDER BY id DESC LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('skipped', 'no_manifest');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_version_check'));
  v_diff := public._sentinel_version_diff(m);
  FOREACH c IN ARRAY ARRAY['site', 'migrations', 'functions'] LOOP
    v_aligned := coalesce((v_diff->c->>'aligned')::boolean, false);
    SELECT * INTO v_prev FROM public.sentinel_version_state WHERE component = c;
    INSERT INTO public.sentinel_version_state AS s (component, aligned, details, manifest_id, since, checked_at)
    VALUES (c, v_aligned, v_diff->c, m.id, p_now, p_now)
    ON CONFLICT (component) DO UPDATE
       SET details = EXCLUDED.details, manifest_id = EXCLUDED.manifest_id, checked_at = p_now,
           since = CASE WHEN s.aligned = EXCLUDED.aligned THEN s.since ELSE p_now END,
           aligned = EXCLUDED.aligned;
    SELECT * INTO v_issue FROM public.sentinel_issues WHERE fingerprint = 'version_drift:' || c;
    IF NOT v_aligned AND p_now - m.received_at >= make_interval(mins => greatest(0, coalesce(p_grace_minutes, 60)))
       AND (v_issue.id IS NULL OR v_issue.status IN ('resolved')) THEN
      v_title := 'Versions désalignées : ' || CASE c
        WHEN 'site' THEN 'le site ne tourne pas sur ' || left(m.commit_sha, 12)
        WHEN 'migrations' THEN jsonb_array_length(v_diff->c->'missing') || ' migration(s) non posée(s), '
                               || jsonb_array_length(v_diff->c->'unknown') || ' inconnue(s) du dépôt'
        ELSE jsonb_array_length(v_diff->c->'behind') || ' fonction(s) serveur en retard sur le dépôt'
      END;
      PERFORM public.sentinel_ingest(jsonb_build_object(
        'v', 1, 'fingerprint', 'version_drift:' || c, 'occurred_at', p_now, 'release', left(m.commit_sha, 12),
        'environment', 'production', 'surface', 'unknown',
        'error', jsonb_build_object('type', 'unknown', 'name', 'Versions', 'message', left(v_title, 1000), 'code', 'VERSION_DRIFT'),
        'url', NULL, 'claimed_tenant', NULL, 'breadcrumbs', '[]'::jsonb,
        'context', jsonb_build_object('component', c, 'commit', m.commit_sha, 'diff', v_diff->c)),
        'versions:' || c, NULL);
      v_opened := v_opened + 1;
    ELSIF v_aligned AND v_issue.id IS NOT NULL AND v_issue.status IN ('unresolved', 'in_progress') THEN
      UPDATE public.sentinel_issues
         SET status = 'resolved', status_changed_at = p_now, status_changed_by = NULL,
             status_note = 'Versions réalignées', resolved_release = left(m.commit_sha, 12)
       WHERE id = v_issue.id;
      INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
      VALUES (v_issue.id, v_issue.status, 'resolved', NULL, 'manual', 'Versions réalignées');
      v_resolved := v_resolved + 1;
    END IF;
  END LOOP;
  RETURN jsonb_build_object('manifest', m.commit_sha, 'opened', v_opened, 'resolved', v_resolved, 'diff', v_diff);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_version_check(timestamptz, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_version_check(timestamptz, integer) TO service_role;

-- Lecture (exploitant) : le dernier manifeste et l'état de chaque composant.
CREATE OR REPLACE FUNCTION public.sentinel_version_status()
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  m public.sentinel_version_manifests%ROWTYPE;
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO m FROM public.sentinel_version_manifests ORDER BY id DESC LIMIT 1;
  RETURN jsonb_build_object(
    'enabled', coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'versions'), false),
    'manifest', CASE WHEN m.id IS NULL THEN NULL ELSE jsonb_build_object(
      'commit', m.commit_sha, 'received_at', m.received_at, 'since_version', m.since_version,
      'migrations', cardinality(m.migrations), 'functions', (SELECT count(*) FROM jsonb_object_keys(m.functions))) END,
    'components', coalesce((SELECT jsonb_object_agg(s.component, jsonb_build_object(
      'aligned', s.aligned, 'since', s.since, 'checked_at', s.checked_at, 'details', s.details))
      FROM public.sentinel_version_state s), '{}'::jsonb));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_version_status() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_version_status() TO authenticated;

-- Interrupteurs : `versions` rejoint la liste.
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
  IF p_key IS NULL OR p_key NOT IN ('monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions') OR p_enabled IS NULL THEN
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
            FROM unnest(ARRAY['monitors', 'weekly_digest', 'vitals_check', 'http_monitors', 'versions']) AS k);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_settings_list() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_settings_list() TO authenticated;
