create table public.people (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id)
);

create table public.people_old as select * from public.people;

alter table public.people rename to contacts;
alter table public.contacts enable row level security;

drop table if exists public.people_old;
