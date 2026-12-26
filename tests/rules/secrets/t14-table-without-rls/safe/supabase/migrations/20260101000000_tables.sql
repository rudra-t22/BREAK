-- Notes app
create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text default 'write; here'
);

CREATE TABLE IF NOT EXISTS "Profiles" (
  id uuid primary key
);

create schema private;
create table private.audit_log (id bigint);
create temporary table import_rows (id bigint);
create table old_drafts (id bigint);
