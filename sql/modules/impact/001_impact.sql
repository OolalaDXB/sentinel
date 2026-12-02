-- Sentinel, module « impact » — ce qu'un problème coûte, dit en langage
-- métier (version 1).
--
-- Une pile d'appels ne dit pas qui est bloqué ni ce qui est en jeu. L'hôte,
-- qui connaît ses clients et ses commandes, le rend par un crochet :
--   public.sentinel_host_issue_impact(p_issue uuid) RETURNS jsonb
--     {clients, staff, anonymous, checkout_blocked, pending_orders: [{currency, count, total}]}
-- Le paquet ne fait que le servir à l'exploitant. Jamais un nom ni une
-- adresse : des comptes et des montants.
CREATE OR REPLACE FUNCTION public.sentinel_issue_impact(p_issue uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'public'
AS $function$
DECLARE
  v jsonb;
BEGIN
  IF NOT coalesce(public.sentinel_host_is_operator(), false) THEN
    RAISE EXCEPTION 'SENTINEL_NOT_OPERATOR' USING ERRCODE = '42501';
  END IF;
  IF to_regprocedure('public.sentinel_host_issue_impact(uuid)') IS NULL THEN
    RETURN NULL;
  END IF;
  EXECUTE 'SELECT public.sentinel_host_issue_impact($1)' INTO v USING p_issue;
  RETURN CASE WHEN jsonb_typeof(v) = 'object' THEN v END;
END;
$function$;
REVOKE ALL ON FUNCTION public.sentinel_issue_impact(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.sentinel_issue_impact(uuid) TO authenticated;
