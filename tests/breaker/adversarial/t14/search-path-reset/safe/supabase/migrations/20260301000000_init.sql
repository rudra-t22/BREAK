create schema private;
set search_path to private;
create table audit_log (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text
);
reset search_path;

create table notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text
);
alter table notes enable row level security;
create policy "Own rows" on notes for all to authenticated
  using ((select auth.uid()) = user_id);
