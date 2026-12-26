create table public.jobs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text
);
-- only the server may use this
revoke all on table public.jobs from anon, authenticated;
