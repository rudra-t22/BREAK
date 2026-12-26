create table public.events (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id),
  title text not null
);
create table public.attendees (
  event_id uuid not null references public.events (id),
  email text not null
);
