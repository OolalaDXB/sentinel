-- Sentinel, schéma 008 : une alerte ne part que pour un problème qui demande
-- quelque chose (2026-11-12).
--
-- Constat : un doublon de SKU refusé par la base (saisie à corriger, classé
-- « pour information » au cockpit) a fait partir DEUX alertes le 2026-11-12 à
-- 14:01 — « nouveau problème » et « régression » —, parce que
-- `_sentinel_alert` ne regardait que la règle et le plafond, jamais la
-- gravité. La décision d'alerte suit désormais la même règle que l'écran
-- (`isExpectedDataRefusal` du paquet) :
--   * un code SQL « attendu » (doublon, clé étrangère, contrainte, valeur
--     refusée) n'est un refus normal que sur une ÉCRITURE d'une table que
--     l'hôte a déclarée de SAISIE ; la table et l'opération se lisent sur le
--     titre que la capture d'un refus écrit (« insert <table> refusé
--     (23505) : … »). Table inconnue, nouvelle, lecture, appel de fonction :
--     il alerte ;
--   * une coupure réseau de la personne n'alerte pas (empreinte `network:` du
--     navigateur) ; une panne qu'ouvre Sentinel (`uptime_down:`…) alerte.
-- Tout le reste alerte comme avant. Une décision de NE PAS alerter est
-- inscrite (`sentinel_alerts`, erreur `SUPPRESSED_INFO`), sans compter dans
-- le plafond horaire : on peut compter les alertes évitées.
--
-- Crochet facultatif de l'hôte :
--   public.sentinel_host_input_resources() RETURNS TABLE (resource text)
-- les tables de SAISIE, où un refus attendu se corrige par la personne
-- (catalogue, répertoire…). Absent ⇒ aucune : tout refus alerte.
--
-- Ce schéma porte la définition DÉFINITIVE de `_sentinel_alert` (silence des
-- exercices du module moniteurs compris) : il se pose APRÈS
-- `modules/monitors/004`.

CREATE OR REPLACE FUNCTION public.sentinel_expected_refusal(p_code text, p_title text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  m text[];
  v_input boolean := false;
BEGIN
  IF p_code IS NULL OR p_code NOT IN ('23505', '23503', '23514', '23502', '22P02', '22001', '22003', '22007', '22008') THEN
    RETURN false;
  END IF;
  m := regexp_match(coalesce(p_title, ''), '^(select|insert|update|upsert|delete|rpc) ([a-z0-9_]{1,63}) (?:refusé \(|: aucune ligne touchée)');
  IF m IS NULL OR m[1] NOT IN ('insert', 'update', 'upsert', 'delete') THEN
    RETURN false;
  END IF;
  IF to_regprocedure('public.sentinel_host_input_resources()') IS NOT NULL THEN
    EXECUTE 'SELECT EXISTS (SELECT 1 FROM public.sentinel_host_input_resources() c WHERE c.resource = $1)'
       INTO v_input USING m[2];
  END IF;
  RETURN coalesce(v_input, false);
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_expected_refusal(text, text) FROM PUBLIC, anon, authenticated;

-- Faut-il prévenir pour ce problème ? Rend la raison de NE PAS le faire, ou NULL.
CREATE OR REPLACE FUNCTION public.sentinel_issue_alert_suppression(p_issue uuid)
 RETURNS text
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
  SELECT CASE
    -- Une coupure du réseau de la PERSONNE (empreinte du navigateur), jamais
    -- un problème que Sentinel ouvre lui-même (panne d'une adresse surveillée…).
    WHEN i.error_type = 'network' AND i.fingerprint LIKE 'network:%' THEN 'network'
    WHEN public.sentinel_expected_refusal(i.code, i.title) THEN 'expected_refusal'
  END
    FROM public.sentinel_issues i
   WHERE i.id = p_issue
$function$;
REVOKE ALL ON FUNCTION public.sentinel_issue_alert_suppression(uuid) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public._sentinel_alert(p_kind text, p_issue uuid, p_payload jsonb)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v_rule public.sentinel_alert_rules%ROWTYPE;
  v_ok boolean := false;
  v_err text;
  v_silent boolean := coalesce(current_setting('sentinel.alert_silent', true), '') = 'on';
  v_suppressed text;
BEGIN
  SELECT * INTO v_rule FROM public.sentinel_alert_rules WHERE kind = p_kind;
  IF NOT FOUND OR NOT v_rule.enabled THEN
    RETURN false;
  END IF;
  IF EXISTS (SELECT 1 FROM public.sentinel_issues WHERE id = p_issue AND status = 'ignored') THEN
    RETURN false;
  END IF;
  -- Un problème « pour information » ne réveille personne : la décision est
  -- inscrite, hors plafond.
  IF p_issue IS NOT NULL AND p_kind IN ('new_issue', 'regression', 'frequency') THEN
    v_suppressed := public.sentinel_issue_alert_suppression(p_issue);
    IF v_suppressed IS NOT NULL THEN
      INSERT INTO public.sentinel_alerts (issue_id, kind, dispatched, error, silent)
      VALUES (p_issue, p_kind, false, 'SUPPRESSED_INFO:' || v_suppressed, v_silent);
      RETURN false;
    END IF;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sentinel_alert'));
  IF NOT v_silent AND (SELECT count(*) FROM public.sentinel_alerts
                        WHERE requested_at > now() - interval '1 hour' AND NOT silent
                          AND coalesce(error, '') NOT LIKE 'SUPPRESSED_INFO:%') >= 10 THEN
    RETURN false;
  END IF;
  IF p_kind = 'frequency' AND EXISTS (
    SELECT 1 FROM public.sentinel_alerts
     WHERE issue_id = p_issue AND kind = 'frequency'
       AND requested_at > now() - make_interval(mins => v_rule.cooldown_minutes)) THEN
    RETURN false;
  END IF;
  BEGIN
    v_ok := coalesce(public.sentinel_host_alert(p_kind, p_issue, p_payload), false);
  EXCEPTION WHEN OTHERS THEN
    v_ok := false;
    v_err := left(SQLERRM, 300);
  END;
  INSERT INTO public.sentinel_alerts (issue_id, kind, dispatched, error, silent)
  VALUES (p_issue, p_kind, v_ok, CASE WHEN v_ok THEN NULL ELSE coalesce(v_err, 'NOT_DISPATCHED') END, v_silent);
  RETURN v_ok;
END;
$function$;
REVOKE ALL ON FUNCTION public._sentinel_alert(text, uuid, jsonb) FROM PUBLIC, anon, authenticated;
