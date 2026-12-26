create table public.rooms (
  id uuid primary key default gen_random_uuid(),
  name text not null
);
create table public.messages (
  id bigint generated always as identity primary key,
  room_id uuid not null references public.rooms (id),
  body text not null
);

alter table public.rooms enable row level security;
alter table public.messages enable row level security;
