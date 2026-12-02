-- =====================================================================
-- Sentinel — core contract, on a schema installed by scripts/db-test.sh.
-- Prints one line: SENTINEL_TESTS ok=N fail=M. Everything is rolled back.
-- =====================================================================
begin;
create temp table _r (name text, ok boolean, detail text);

create or replace function pg_temp.ev(p_fp text, p_surface text default 'erp', p_tenant uuid default null)
returns jsonb language sql as $$
  select jsonb_build_object(
    'v', 1, 'fingerprint', p_fp, 'occurred_at', now(), 'release', 'abc123', 'environment', 'production',
    'surface', p_surface,
    'error', jsonb_build_object('type', 'javascript', 'name', 'TypeError', 'message', 'a.b is undefined', 'code', null),
    'url', '/orders', 'claimed_tenant', p_tenant, 'breadcrumbs', '[]'::jsonb, 'context', '{}'::jsonb)
$$;

do $$
declare
  t uuid := '00000000-0000-0000-0000-0000000000a1';
  member uuid := '00000000-0000-0000-0000-0000000000b1';
  stranger uuid := '00000000-0000-0000-0000-0000000000b2';
  r jsonb; issue uuid; n int; i int; st text; code text;
begin
  -- 1. An event becomes a problem; the tenant is the one the host vouches for.
  r := public.sentinel_ingest(pg_temp.ev('javascript:contract'), 'user:' || member, member);
  issue := (r->>'issue_id')::uuid;
  insert into _r values ('accepted, new problem', (r->>'accepted')::boolean and (r->>'new_issue')::boolean, r::text);
  insert into _r values ('tenant = the host''s answer', r->>'tenant_id' is null, r::text);  -- no claimed tenant sent

  r := public.sentinel_ingest(pg_temp.ev('javascript:contract', 'portal', t), 'user:' || member, member);
  insert into _r values ('same fingerprint, same problem', (r->>'issue_id')::uuid = issue and not (r->>'new_issue')::boolean, r::text);
  insert into _r values ('claimed tenant kept for its member', r->>'tenant_id' = t::text, r::text);
  r := public.sentinel_ingest(pg_temp.ev('javascript:contract', 'erp', t), 'user:' || stranger, stranger);
  insert into _r values ('claimed tenant dropped for a stranger', r->>'tenant_id' is null, r::text);
  select event_count into n from sentinel_issues where id = issue;
  insert into _r values ('event counter', n = 3, n::text);

  -- 2. What the browser sends is not believed.
  r := public.sentinel_ingest(pg_temp.ev('javascript:contract', 'mars'), 'k', null);
  insert into _r values ('unknown surface refused', not (r->>'accepted')::boolean and r->>'reason' = 'INVALID', r::text);

  -- 3. Rate limit: 30 a minute per key.
  n := 0;
  for i in 1..31 loop
    r := public.sentinel_ingest(pg_temp.ev('javascript:rate'), 'ip:contract', null);
    if (r->>'accepted')::boolean then n := n + 1; end if;
  end loop;
  insert into _r values ('30 per minute per key, the 31st refused', n = 30, n::text);

  -- 4. Lifecycle: only an operator triages; a resolved problem that comes back is a regression.
  begin
    perform set_config('test.operator', '', true);
    perform public.sentinel_set_issue_status(issue, 'resolved', null);
    code := 'none';
  exception when others then code := sqlstate;
  end;
  insert into _r values ('a non-operator cannot triage', code = '42501', code);

  perform set_config('test.operator', 'on', true);
  perform public.sentinel_set_issue_status(issue, 'resolved', null);
  perform set_config('test.operator', '', true);
  r := public.sentinel_ingest(pg_temp.ev('javascript:contract'), 'user:' || member, member);
  select status, regression_count into st, n from sentinel_issues where id = issue;
  insert into _r values ('resolved then seen again = regression', st = 'unresolved' and n = 1, st || ' ' || n);
end $$;

-- 5. Client roles reach nothing.
do $$
declare code text;
begin
  begin
    set local role authenticated;
    perform 1 from sentinel_issues limit 1;
    code := 'none';
  exception when others then code := sqlstate;
  end;
  reset role;
  insert into _r values ('authenticated cannot read problems', code = '42501', code);
  begin
    set local role authenticated;
    perform public.sentinel_ingest('{}'::jsonb, 'k', null);
    code := 'none';
  exception when others then code := sqlstate;
  end;
  reset role;
  insert into _r values ('authenticated cannot call the receiver', code = '42501', code);
  begin
    set local role anon;
    perform public.sentinel_host_tenant(null, null);
    code := 'none';
  exception when others then code := sqlstate;
  end;
  reset role;
  insert into _r values ('anon cannot call a host hook', code = '42501', code);
end $$;

select format('%s %s%s', case when ok then 'ok  ' else 'FAIL' end, name, case when ok then '' else ' — ' || coalesce(detail, '') end) from _r;
select format('SENTINEL_TESTS ok=%s fail=%s', count(*) filter (where ok), count(*) filter (where not ok)) from _r;
rollback;
