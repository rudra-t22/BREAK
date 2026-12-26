create table public.rooms (
  id uuid primary key default gen_random_uuid(),
  name text not null
);
create table public.messages (
  id bigint generated always as identity primary key,
  room_id uuid not null references public.rooms (id),
  sender_id uuid not null references auth.users (id),
  body text not null
);
create table public.room_members (
  room_id uuid not null references public.rooms (id),
  user_id uuid not null references auth.users (id),
  primary key (room_id, user_id)
);

alter table public.rooms enable row level security;
alter table public.messages enable row level security;
alter table public.room_members enable row level security;

create policy "Members can read messages" on public.messages
  for select using (
    exists (
      select 1 from public.room_members m
      where m.room_id = messages.room_id and m.user_id = auth.uid()
    )
  );
