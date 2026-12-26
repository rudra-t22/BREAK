-- Up Migration
create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text
);

-- Down Migration
drop table public.notes;
