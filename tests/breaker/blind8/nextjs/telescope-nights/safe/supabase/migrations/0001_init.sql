-- Telescope Nights: public observing evenings at the hill observatory

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text not null default '',
  role text not null default 'member' check (role in ('member', 'guide'))
);

create table public.nights (
  id bigint generated always as identity primary key,
  title text not null,
  starts_at timestamptz not null,
  seats int not null default 20
);

create table public.bookings (
  id uuid primary key default gen_random_uuid(),
  night_id bigint not null references public.nights (id),
  user_id uuid not null references auth.users (id),
  phone text not null,
  people int not null check (people between 1 and 6),
  created_at timestamptz not null default now()
);

create table public.observation_logs (
  id bigint generated always as identity primary key,
  night_id bigint not null references public.nights (id),
  author_id uuid not null references auth.users (id),
  body text not null,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.nights enable row level security;
alter table public.bookings enable row level security;
alter table public.observation_logs enable row level security;

create policy "own profile" on public.profiles
  for select to authenticated using (id = auth.uid());
create policy "edit own profile" on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
revoke insert, update on public.profiles from anon, authenticated;
grant update (display_name) on public.profiles to authenticated;

-- the calendar is on the public home page
create policy "calendar" on public.nights for select using (true);
create policy "guides plan nights" on public.nights
  for insert to authenticated
  with check (exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'guide'));

create policy "read bookings" on public.bookings
  for select to authenticated using (user_id = auth.uid());
create policy "book for yourself" on public.bookings
  for insert to authenticated with check (user_id = auth.uid());

create policy "logs are public to read" on public.observation_logs for select using (true);
create policy "write own logs" on public.observation_logs
  for insert to authenticated with check (author_id = auth.uid());

create function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, display_name, role)
  values (new.id, coalesce(new.raw_user_meta_data ->> 'display_name', ''), 'member');
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();
