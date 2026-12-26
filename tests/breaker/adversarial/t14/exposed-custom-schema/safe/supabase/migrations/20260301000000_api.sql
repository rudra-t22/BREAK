-- Only the server uses this schema
create schema api;
grant usage on schema api to service_role;
grant all on all tables in schema api to service_role;
alter default privileges for role postgres in schema api
  grant all on tables to service_role;

create table api.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text
);
