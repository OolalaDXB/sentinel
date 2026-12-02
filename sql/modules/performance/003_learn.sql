-- Module « performance », schéma 003 : le détecteur ne s'alarme plus d'un
-- bruit, et APPREND d'une résolution (constat du 2026-11-27).
--
-- Deux défauts du schéma 002, vus sur la prod :
--   * le seuil « > +20 % » se franchissait au PREMIER cran mesurable : les
--     mesures sont rangées par classes géométriques de 10 %, deux classes font
--     1,1 × 1,1 = +21 %. LCP et TTFB de la connexion au portail Pro ont ouvert
--     deux problèmes à +21 % sur une quarantaine de mesures — la même hausse
--     figurait sur une dizaine d'autres pages, faute de mesures pour alerter ;
--   * un problème RÉSOLU revenait sur les mesures d'AVANT son correctif : la
--     fenêtre récente fait 7 jours, le CLS corrigé le 26/11 a été rouvert le
--     27/11 par les chargements du 20 au 26.
-- Désormais :
--   * dégradé = au moins TROIS classes de hausse (p75 récent ≥ 1,33 × la
--     référence, soit +33 %) ;
--   * un problème résolu n'est rejugé que sur les mesures prises à partir du
--     LENDEMAIN de sa résolution, 30 au moins, contre la même référence : tant
--     qu'il n'y en a pas assez, rien ne le rouvre ; s'il revient vraiment, c'est
--     une régression, alertée comme telle.
-- `_sentinel_vitals_verdicts` garde sa signature (écran, résumé) et lit la
-- fonction bornée sans borne.

CREATE OR REPLACE FUNCTION public._sentinel_vitals_verdicts_since(p_recent_days integer, p_baseline_days integer, p_recent_from date)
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
       -- Fenêtre récente bornée par `p_recent_from` : ce qui la précède en est
       -- RETIRÉ (ni récent, ni référence).
       AND NOT (b.day > x.today - x.rd AND p_recent_from IS NOT NULL AND b.day < p_recent_from)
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
           WHEN r.p75 >= b.p75 * 1.33 THEN 'degraded'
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
REVOKE ALL ON FUNCTION public._sentinel_vitals_verdicts_since(integer, integer, date) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public._sentinel_vitals_verdicts(p_recent_days integer DEFAULT 7, p_baseline_days integer DEFAULT 28)
 RETURNS TABLE (route text, metric text, verdict text, recent_n bigint, recent_p75 double precision,
                baseline_n bigint, baseline_p75 double precision, change_pct integer, latest_release text)
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  SELECT * FROM public._sentinel_vitals_verdicts_since(p_recent_days, p_baseline_days, NULL)
$function$;
REVOKE ALL ON FUNCTION public._sentinel_vitals_verdicts(integer, integer) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.sentinel_vitals_check(p_days integer DEFAULT 30)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  r record;
  r2 record;
  v_from date;
  v_learned integer := 0;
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
    -- Déjà ouvert, ou ignoré : pas recompté chaque nuit.
    CONTINUE WHEN EXISTS (SELECT 1 FROM public.sentinel_issues i
                           WHERE i.fingerprint = v_fp AND i.status IN ('unresolved', 'in_progress', 'ignored'));
    -- Résolu : il ne revient que sur des mesures prises APRÈS la résolution,
    -- à partir du lendemain. Avant, la fenêtre de 7 jours mêle les chargements
    -- d'avant le correctif et rouvrirait le problème qu'il a corrigé.
    SELECT (i.status_changed_at AT TIME ZONE 'UTC')::date + 1 INTO v_from
      FROM public.sentinel_issues i WHERE i.fingerprint = v_fp AND i.status = 'resolved';
    IF v_from IS NOT NULL THEN
      SELECT * INTO r2 FROM public._sentinel_vitals_verdicts_since(7, greatest(1, least(coalesce(p_days, 30), 90)), v_from) s
       WHERE s.route = r.route AND s.metric = r.metric;
      IF r2.verdict IS DISTINCT FROM 'degraded' THEN v_learned := v_learned + 1; CONTINUE; END IF;
      r := r2;
    END IF;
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
  RETURN jsonb_build_object('opened', v_opened, 'healthy', v_healthy, 'insufficient', v_insufficient,
                            'after_resolution', v_learned);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_vitals_check(integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sentinel_vitals_check(integer) TO service_role;
