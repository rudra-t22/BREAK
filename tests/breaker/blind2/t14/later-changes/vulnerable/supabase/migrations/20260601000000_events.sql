create table public.events (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id),
  title text not null
);
create table public.attendees (
  event_id uuid not null references public.events (id),
  email text not null,
  primary key (event_id, email)
);
create table public.event_photos (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.events (id)
);
alter table public.events enable row level security;
alter table public.event_photos enable row level security;

create policy "Owners manage events" on public.events
  for all using (auth.uid() = owner_id);
