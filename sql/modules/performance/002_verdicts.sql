-- Module « performance », schéma 002 : un verdict HONNÊTE — sain, dégradé, ou
-- données insuffisantes (P2 du mandat de clôture, 2026-11-13).
--
-- Constat de la prod (2026-11-12) : 6 mesures en tout, sur deux versions du
-- même jour. La règle du schéma 001 comparait la DERNIÈRE version à la
-- précédente, 30 mesures de chaque côté : avec un déploiement par jour et un
-- trafic de boutique, elle n'atteignait jamais son seuil — et l'écran, faute de
-- régression, avait l'air sain. Une absence de preuve n'est pas une réussite.
--
-- RÈGLES
--   * Comparaison sur une FENÊTRE glissante, pas d'une version à l'autre :
--     les `p_recent_days` derniers jours (7 par défaut, toutes versions) contre
--     les `p_baseline_days` jours d'avant (28 par défaut). Une version déployée
--     tous les jours n'empêche plus de conclure.
--   * Pour chaque route et mesure, et pour l'ensemble des routes (`*`) :
--       insufficient — moins de 30 mesures d'un côté ou de l'autre : on ne
--                      conclut RIEN, et on le dit ;
--       degraded     — p75 récent > p75 de référence de plus de 20 % ;
--       healthy      — assez de mesures des deux côtés, pas de dégradation.
--   * `sentinel_vitals_check` n'ouvre un problème que sur `degraded` ; un
--     problème déjà ouvert (ou ignoré) n'est pas recompté chaque nuit, un
--     problème RÉSOLU qui revient est une régression.
--   * Ce sont des mesures du CHARGEMENT de la page (route d'arrivée) : LCP,
--     TTFB et CLS s'arrêtent à lui ; l'INP couvre la visite. Une navigation
--     interne n'est jamais présentée comme un chargement.

CREATE OR REPLACE FUNCTION public._sentinel_vitals_verdicts(p_recent_days integer DEFAULT 7, p_baseline_days integer DEFAULT 28)
 RETURNS TABLE (route text, metric text, verdict text, recent_n bigint, recent_p75 double precision,
                baseline_n bigint, baseline_p75 double precision, change_pct integer, latest_release text)
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  WITH bounds AS (
    SELECT (now() AT TIME ZONE 'UTC')::date AS today,
           greatest(1, least(coalesce(p_recent_days, 7), 30)) AS rd,
           greatest(1, least(coalesce(p_baseline_days, 28), 90)) AS bd
  ), tagged AS (
    SELECT b.route, b.metric, b.bin, b.n, b.release, b.day,
           CASE WHEN b.day > x.today - x.rd THEN 'recent' ELSE 'baseline' END AS win
      FROM public.sentinel_vitals_buckets b, bounds x
     WHERE b.day > x.today - x.rd - x.bd
  ), both_scopes AS (
    SELECT route, metric, bin, n, release, day, win FROM tagged
    UNION ALL
    SELECT '*', metric, bin, n, release, day, win FROM tagged
  ), agg AS (
    SELECT route, metric, win, bin, sum(n) AS n FROM both_scopes GROUP BY 1, 2, 3, 4
  ), cum AS (
    SELECT a.*, sum(a.n) OVER (PARTITION BY a.route, a.metric, a.win ORDER BY a.bin) AS cum_n,
           sum(a.n) OVER (PARTITION BY a.route, a.metric, a.win) AS total
      FROM agg a
  ), pct AS (
    SELECT route, metric, win, max(total)::bigint AS n,
           public.sentinel_vitals_bin_upper(metric, min(bin) FILTER (WHERE cum_n >= 0.75 * total)::smallint) AS p75
      FROM cum GROUP BY 1, 2, 3
  ), keys AS (
    SELECT DISTINCT route, metric FROM both_scopes
  ), latest AS (
    SELECT DISTINCT ON (route, metric) route, metric, nullif(release, '') AS release
      FROM both_scopes WHERE win = 'recent' ORDER BY route, metric, day DESC, release DESC
  )
  SELECT k.route, k.metric,
         CASE
           WHEN coalesce(r.n, 0) < 30 OR coalesce(b.n, 0) < 30 OR coalesce(b.p75, 0) <= 0 THEN 'insufficient'
           WHEN r.p75 > b.p75 * 1.2 THEN 'degraded'
           ELSE 'healthy'
         END,
         coalesce(r.n, 0), r.p75, coalesce(b.n, 0), b.p75,
         CASE WHEN coalesce(b.p75, 0) > 0 AND r.p75 IS NOT NULL THEN round((r.p75 / b.p75 - 1) * 100)::integer END,
         l.release
    FROM keys k
    LEFT JOIN pct r ON r.route = k.route AND r.metric = k.metric AND r.win = 'recent'
    LEFT JOIN pct b ON b.route = k.route AND b.metric = k.metric AND b.win = 'baseline'
    LEFT JOIN latest l ON l.route = k.route AND l.metric = k.metric
$function$;
REVOKE ALL ON FUNCTION public._sentinel_vitals_verdicts(integer, integer) FROM PUBLIC, anon, authenticated;

-- Les dégradations, sous la forme que lisait l'écran (compatibilité) : la
-- fenêtre récente tient lieu de « version », la référence de « précédente ».
CREATE OR REPLACE FUNCTION public._sentinel_vitals_regressions(p_days integer)
 RETURNS TABLE (route text, metric text, release text, previous_release text, p75 double precision, previous_p75 double precision, n bigint, previous_n bigint, regressed boolean)
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  SELECT v.route, v.metric, v.latest_release, NULL::text, v.recent_p75, v.baseline_p75, v.recent_n, v.baseline_n,
         v.verdict = 'degraded'
    FROM public._sentinel_vitals_verdicts(7, greatest(1, least(coalesce(p_days, 30), 90))) v
$function$;
REVOKE ALL ON FUNCTION public._sentinel_vitals_regressions(integer) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.sentinel_vitals_summary(p_days integer DEFAULT 30)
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
    'rows', coalesce((SELECT jsonb_agg(jsonb_build_object(
               'release', nullif(x.release, ''), 'route', x.route, 'metric', x.metric, 'n', x.n,
               'p50', x.p50, 'p75', x.p75, 'p95', x.p95, 'first_day', x.first_day, 'last_day', x.last_day)
             ORDER BY x.route, x.metric, x.last_day DESC) FROM public._sentinel_vitals_percentiles(p_days) x), '[]'::jsonb),
    'regressions', coalesce((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.route, r.metric)
                               FROM public._sentinel_vitals_regressions(p_days) r WHERE r.regressed), '[]'::jsonb),
    'window', jsonb_build_object('recent_days', 7, 'baseline_days', greatest(1, least(coalesce(p_days, 30), 90)), 'min_samples', 30),
    'verdicts', coalesce((SELECT jsonb_agg(to_jsonb(v) ORDER BY (v.route <> '*'), v.route, v.metric)
                            FROM public._sentinel_vitals_verdicts(7, greatest(1, least(coalesce(p_days, 30), 90))) v), '[]'::jsonb));
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_vitals_summary(integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_vitals_summary(integer) TO authenticated;

CREATE OR REPLACE FUNCTION public.sentinel_vitals_check(p_days integer DEFAULT 30)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  r record;
  v_fp text;
  v_opened integer := 0;
  v_insufficient integer := 0;
  v_healthy integer := 0;
  v_label text;
BEGIN
  IF NOT coalesce((SELECT enabled FROM public.sentinel_settings WHERE key = 'vitals_check'), false) THEN
    RETURN jsonb_build_object('skipped', 'disabled');
  END IF;
  -- L'ensemble des pages (`*`) ne double pas une page déjà dégradée : il
  -- n'ouvre un problème que quand aucune page seule ne peut le dire.
  FOR r IN WITH v AS (SELECT * FROM public._sentinel_vitals_verdicts(7, greatest(1, least(coalesce(p_days, 30), 90))))
           SELECT * FROM v
            WHERE NOT (v.route = '*' AND v.verdict = 'degraded'
                       AND EXISTS (SELECT 1 FROM v w WHERE w.metric = v.metric AND w.route <> '*' AND w.verdict = 'degraded')) LOOP
    IF r.verdict = 'insufficient' THEN v_insufficient := v_insufficient + 1; CONTINUE; END IF;
    IF r.verdict = 'healthy' THEN v_healthy := v_healthy + 1; CONTINUE; END IF;
    v_fp := 'perf_regression:' || left(md5(r.metric || '|' || r.route), 24);
    -- Déjà ouvert, ou ignoré : pas recompté chaque nuit. Résolu : il revient.
    CONTINUE WHEN EXISTS (SELECT 1 FROM public.sentinel_issues i
                           WHERE i.fingerprint = v_fp AND i.status IN ('unresolved', 'in_progress', 'ignored'));
    v_label := upper(r.metric) || ' p75 +' || r.change_pct::text || ' % sur '
               || CASE WHEN r.route = '*' THEN 'l''ensemble des pages' ELSE r.route END;
    PERFORM public.sentinel_ingest(jsonb_build_object(
      'v', 1, 'fingerprint', v_fp, 'occurred_at', now(), 'release', r.latest_release, 'environment', 'production',
      'surface', 'unknown',
      'error', jsonb_build_object('type', 'unknown', 'name', 'PerformanceRegression', 'message', left(v_label, 1000), 'code', 'PERF_REGRESSION'),
      'url', CASE WHEN r.route = '*' THEN '/' ELSE r.route END, 'claimed_tenant', NULL, 'breadcrumbs', '[]'::jsonb,
      'context', jsonb_build_object('metric', r.metric, 'route', r.route, 'p75', round(r.recent_p75::numeric, 3),
                                    'baseline_p75', round(r.baseline_p75::numeric, 3),
                                    'samples', r.recent_n, 'baseline_samples', r.baseline_n)),
      'perf:' || r.metric, NULL);
    v_opened := v_opened + 1;
  END LOOP;
  RETURN jsonb_build_object('opened', v_opened, 'healthy', v_healthy, 'insufficient', v_insufficient);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_vitals_check(integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_vitals_check(integer) TO service_role;
