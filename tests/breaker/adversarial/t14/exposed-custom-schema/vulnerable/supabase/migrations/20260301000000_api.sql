-- https://supabase.com/docs/guides/api/using-custom-schemas
create schema api;
grant usage on schema api to anon, authenticated, service_role;
grant all on all tables in schema api to anon, authenticated, service_role;
alter default privileges for role postgres in schema api
  grant all on tables to anon, authenticated, service_role;

create table api.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text
);
