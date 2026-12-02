-- Module « versions », schéma 002 : une migration fusionnée qui attend sa
-- pose n'est pas une panne (décision du 2026-11-27).
--
-- L'ordre des gestes est « fusionner, puis poser » : chaque pose qui attendait
-- plus d'une heure ouvrait un écart URGENT, poussé sur le téléphone — cette
-- nuit encore, pour deux migrations posées au matin. Désormais, pour les
-- migrations seulement : manquantes en prod, aucune migration inconnue du
-- dépôt, depuis moins de 24 h ⇒ `version_pending:migrations`, à surveiller,
-- e-mail seul (l'hôte choisit le canal). Passé 24 h, l'écart redevient
-- `version_drift:migrations`, urgent, et l'attente se résout. Le site, les
-- fonctions serveur et une migration posée hors du dépôt restent urgents dès
-- le délai de grâce. Réaligné, tout se résout.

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
  v_since timestamptz;
  v_pending boolean;
  v_fp text;
  v_note text;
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
    -- Une migration fusionnée et pas encore posée, rien d'inconnu en prod, depuis
    -- moins de 24 h : le geste normal (fusionner, puis poser) est
    -- en cours — `version_pending:`, à surveiller. Au-delà, ou pour le site et
    -- les fonctions, ou une migration posée hors du dépôt : `version_drift:`,
    -- urgent.
    SELECT since INTO v_since FROM public.sentinel_version_state WHERE component = c;
    v_pending := c = 'migrations' AND NOT v_aligned
                 AND coalesce(jsonb_array_length(v_diff->c->'unknown'), 0) = 0
                 AND p_now - v_since < interval '24 hours';
    v_fp := CASE WHEN v_pending THEN 'version_pending:' ELSE 'version_drift:' END || c;
    SELECT * INTO v_issue FROM public.sentinel_issues WHERE fingerprint = v_fp;
    IF NOT v_aligned AND p_now - m.received_at >= make_interval(mins => greatest(0, coalesce(p_grace_minutes, 60)))
       AND (v_issue.id IS NULL OR v_issue.status IN ('resolved')) THEN
      v_title := CASE WHEN v_pending
        THEN 'Migration(s) fusionnée(s), pas encore posée(s) : ' || jsonb_array_length(v_diff->c->'missing')
        ELSE 'Versions désalignées : ' || CASE c
          WHEN 'site' THEN 'le site ne tourne pas sur ' || left(m.commit_sha, 12)
          WHEN 'migrations' THEN jsonb_array_length(v_diff->c->'missing') || ' migration(s) non posée(s), '
                                 || jsonb_array_length(v_diff->c->'unknown') || ' inconnue(s) du dépôt'
          ELSE jsonb_array_length(v_diff->c->'behind') || ' fonction(s) serveur en retard sur le dépôt'
        END
      END;
      PERFORM public.sentinel_ingest(jsonb_build_object(
        'v', 1, 'fingerprint', v_fp, 'occurred_at', p_now, 'release', left(m.commit_sha, 12),
        'environment', 'production', 'surface', 'unknown',
        'error', jsonb_build_object('type', 'unknown', 'name', 'Versions', 'message', left(v_title, 1000),
                                    'code', CASE WHEN v_pending THEN 'VERSION_PENDING' ELSE 'VERSION_DRIFT' END),
        'url', NULL, 'claimed_tenant', NULL, 'breadcrumbs', '[]'::jsonb,
        'context', jsonb_build_object('component', c, 'commit', m.commit_sha, 'diff', v_diff->c)),
        'versions:' || c, NULL);
      v_opened := v_opened + 1;
    END IF;
    -- Ce qui ne vaut plus se résout : tout, une fois réaligné ; l'attente, une
    -- fois passée en urgent.
    FOR v_issue IN SELECT * FROM public.sentinel_issues
                    WHERE fingerprint IN ('version_drift:' || c, 'version_pending:' || c)
                      AND status IN ('unresolved', 'in_progress')
                      AND (v_aligned OR (NOT v_pending AND fingerprint = 'version_pending:' || c)) LOOP
      v_note := CASE WHEN v_aligned THEN 'Versions réalignées' ELSE 'Toujours pas posée(s) : passé en urgent' END;
      UPDATE public.sentinel_issues
         SET status = 'resolved', status_changed_at = p_now, status_changed_by = NULL,
             status_note = v_note, resolved_release = left(m.commit_sha, 12)
       WHERE id = v_issue.id;
      INSERT INTO public.sentinel_issue_history (issue_id, from_status, to_status, actor, reason, note)
      VALUES (v_issue.id, v_issue.status, 'resolved', NULL, 'manual', v_note);
      v_resolved := v_resolved + 1;
    END LOOP;
  END LOOP;
  RETURN jsonb_build_object('manifest', m.commit_sha, 'opened', v_opened, 'resolved', v_resolved, 'diff', v_diff);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_version_check(timestamptz, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_version_check(timestamptz, integer) TO service_role;
