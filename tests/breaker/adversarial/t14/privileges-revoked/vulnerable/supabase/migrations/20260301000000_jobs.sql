create table public.jobs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text
);
-- signed-in users still have access
revoke all on table public.jobs from anon;
