-- =====================================================================
-- Sentinel — the smallest host there is, for the install test.
--
-- A real host defines these hooks against ITS data (see the README, "Contrat
-- de l'hôte"). This stub defines only the three the schema requires, plus
-- auth.uid() and the three roles a Supabase project has, so the whole schema
-- can be installed into an empty Postgres and its contract checked on every
-- push. It never reaches the network: the alert hook records, it sends nothing.
-- =====================================================================
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin; end if;
end $$;

create schema if not exists auth;
create or replace function auth.uid() returns uuid language sql stable
  as $$ select nullif(current_setting('test.uid', true), '')::uuid $$;

create table if not exists public._stub_alerts (kind text, issue uuid, payload jsonb, at timestamptz default now());

-- The tenant of an event: the stub knows one tenant and one member of it.
create or replace function public.sentinel_host_tenant(p_claimed uuid, p_user uuid) returns uuid
  language sql security definer set search_path = public as $$
  select case when p_claimed = '00000000-0000-0000-0000-0000000000a1'::uuid
               and p_user = '00000000-0000-0000-0000-0000000000b1'::uuid
              then p_claimed end
$$;

-- An operator is whoever the test says, strictly true or false.
create or replace function public.sentinel_host_is_operator() returns boolean
  language sql security definer set search_path = public as $$
  select coalesce(current_setting('test.operator', true) = 'on', false)
$$;

create or replace function public.sentinel_host_alert(p_kind text, p_issue uuid, p_payload jsonb) returns boolean
  language plpgsql security definer set search_path = public as $$
begin
  insert into public._stub_alerts (kind, issue, payload) values (p_kind, p_issue, p_payload);
  return true;
end $$;

revoke all on function public.sentinel_host_tenant(uuid, uuid) from public, anon, authenticated;
revoke all on function public.sentinel_host_is_operator() from public, anon, authenticated;
revoke all on function public.sentinel_host_alert(text, uuid, jsonb) from public, anon, authenticated;
