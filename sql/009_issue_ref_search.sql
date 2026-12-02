-- Sentinel, schéma 009 : un problème se retrouve par sa RÉFÉRENCE.
--
-- La référence d'un problème — les 8 premiers caractères de son identifiant
-- — est celle que l'écran affiche et que l'on se transmet (« f4ebea37 »).
-- La recherche ne lisait que le titre, l'empreinte et le code : taper la
-- référence ne rendait rien. Elle retrouve désormais le problème dont
-- l'identifiant COMMENCE par ce qui est saisi, 4 caractères hexadécimaux au
-- moins (un mot du titre n'est jamais pris pour une référence). Le reste de
-- `sentinel_issue_search` est celui du schéma 006, inchangé.
CREATE OR REPLACE FUNCTION public.sentinel_issue_search(p_filters jsonb DEFAULT '{}'::jsonb, p_cursor jsonb DEFAULT NULL, p_limit integer DEFAULT 50)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  f jsonb := coalesce(p_filters, '{}'::jsonb);
  v_q text := nullif(btrim(f->>'q'), '');
  v_statuses text[] := CASE WHEN jsonb_typeof(f->'statuses') = 'array'
                            THEN ARRAY(SELECT jsonb_array_elements_text(f->'statuses')) END;
  v_surface text := nullif(f->>'surface', '');
  v_tenant uuid;
  v_release text := nullif(btrim(f->>'release'), '');
  v_since timestamptz;
  v_until timestamptz;
  v_assigned text := coalesce(nullif(f->>'assigned', ''), 'any');
  v_merged boolean := coalesce((f->>'include_merged')::boolean, false);
  v_regressed boolean := coalesce((f->>'regressed')::boolean, false);
  v_limit integer := greatest(1, least(coalesce(p_limit, 50), 200));
  v_c_at timestamptz;
  v_c_id uuid;
  v_me uuid := auth.uid();
  v_items jsonb;
  v_counts jsonb;
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  BEGIN
    v_tenant := nullif(f->>'tenant', '')::uuid;
    v_since := nullif(f->>'since', '')::timestamptz;
    v_until := nullif(f->>'until', '')::timestamptz;
    v_c_at := nullif(p_cursor->>'last_seen_at', '')::timestamptz;
    v_c_id := nullif(p_cursor->>'id', '')::uuid;
  EXCEPTION WHEN invalid_text_representation OR invalid_datetime_format OR datetime_field_overflow THEN
    RAISE EXCEPTION 'SENTINEL_FILTER_INVALID' USING ERRCODE = '22023';
  END;
  IF v_assigned NOT IN ('any', 'me', 'none') THEN
    RAISE EXCEPTION 'SENTINEL_FILTER_INVALID' USING ERRCODE = '22023';
  END IF;

  WITH hits AS (
    SELECT i.*
      FROM public.sentinel_issues i
     WHERE (v_merged OR i.merged_into IS NULL)
       AND (v_q IS NULL OR i.title ILIKE '%' || v_q || '%' OR i.fingerprint ILIKE v_q || '%' OR i.code ILIKE v_q
            -- La RÉFÉRENCE d'un problème (les 8 premiers caractères de son
            -- identifiant, montrés partout) le retrouve : 4 caractères
            -- hexadécimaux au moins, jamais un mot du titre.
            OR (v_q ~* '^[0-9a-f-]{4,36}$' AND i.id::text LIKE lower(v_q) || '%'))
       AND (v_surface IS NULL OR v_surface = ANY (i.surfaces))
       AND (v_since IS NULL OR i.last_seen_at >= v_since)
       AND (v_until IS NULL OR i.first_seen_at <= v_until)
       AND (v_assigned = 'any' OR (v_assigned = 'me' AND i.assignee = v_me) OR (v_assigned = 'none' AND i.assignee IS NULL))
       AND (v_release IS NULL OR i.first_release = v_release OR i.last_release = v_release
            OR EXISTS (SELECT 1 FROM public.sentinel_events e WHERE e.issue_id = i.id AND e.release = v_release))
       AND (v_tenant IS NULL OR EXISTS (SELECT 1 FROM public.sentinel_events e WHERE e.issue_id = i.id AND e.tenant_id = v_tenant))
  )
  SELECT
    (SELECT coalesce(jsonb_object_agg(c.status, c.n), '{}'::jsonb)
             || jsonb_build_object('regressed', (SELECT count(*) FROM hits h
                                                 WHERE h.status IN ('unresolved', 'in_progress') AND h.regression_count > 0))
       FROM (SELECT h.status, count(*) AS n FROM hits h GROUP BY h.status) c),
    (SELECT coalesce(jsonb_agg(row_to_json(x) ORDER BY x.last_seen_at DESC, x.id DESC), '[]'::jsonb)
       FROM (
         SELECT h.id, h.fingerprint, h.error_type, h.title, h.code, h.status, h.first_seen_at, h.last_seen_at,
                h.event_count, h.first_release, h.last_release, h.surfaces, h.status_changed_at, h.status_note,
                h.resolved_release, h.regression_count, h.last_regressed_at,
                h.assignee, h.merged_into, h.muted_at, h.muted_until, h.muted_until_count,
                (SELECT count(*) FROM public.sentinel_issue_aliases a WHERE a.issue_id = h.id AND a.active) AS merged_count,
                (SELECT count(DISTINCT e.user_id) FROM public.sentinel_events e WHERE e.issue_id = h.id) AS users_affected,
                (SELECT count(DISTINCT e.tenant_id) FROM public.sentinel_events e WHERE e.issue_id = h.id) AS tenants_affected,
                (SELECT count(*) FROM public.sentinel_events e WHERE e.issue_id = h.id AND e.received_at > now() - interval '24 hours') AS events_24h
           FROM hits h
          WHERE (v_statuses IS NULL OR h.status = ANY (v_statuses))
            AND (NOT v_regressed OR (h.status IN ('unresolved', 'in_progress') AND h.regression_count > 0))
            AND (v_c_at IS NULL OR (h.last_seen_at, h.id) < (v_c_at, v_c_id))
          ORDER BY h.last_seen_at DESC, h.id DESC
          LIMIT v_limit + 1) x)
    INTO v_counts, v_items;

  RETURN jsonb_build_object(
    'items', (SELECT coalesce(jsonb_agg(e), '[]'::jsonb) FROM (SELECT e FROM jsonb_array_elements(v_items) WITH ORDINALITY t(e, n) WHERE n <= v_limit ORDER BY n) z),
    'next_cursor', CASE WHEN jsonb_array_length(v_items) > v_limit
                        THEN jsonb_build_object('last_seen_at', v_items->(v_limit - 1)->>'last_seen_at', 'id', v_items->(v_limit - 1)->>'id') END,
    'counts', v_counts);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_issue_search(jsonb, jsonb, integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_issue_search(jsonb, jsonb, integer) TO authenticated;
