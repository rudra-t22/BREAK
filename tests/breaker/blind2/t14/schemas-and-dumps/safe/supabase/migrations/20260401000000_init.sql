create schema if not exists private;

create table private.stripe_events (
  id text primary key,
  payload jsonb not null
);

create table if not exists "private"."rate_limits" (
  key text primary key,
  hits integer not null default 0
);

create temporary table import_rows (
  email text,
  name text
);

create view private.recent_events as
  select id from private.stripe_events limit 100;

alter table private.stripe_events disable row level security;
