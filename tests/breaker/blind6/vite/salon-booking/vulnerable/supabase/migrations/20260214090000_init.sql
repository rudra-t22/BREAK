create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  role text not null default 'client'
);
alter table public.profiles enable row level security;
create policy "Read own profile" on public.profiles for select using (auth.uid() = id);
create policy "Create own profile" on public.profiles for insert with check (auth.uid() = id);

create table public.bookings (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  client_name text not null,
  client_phone text not null,
  starts_at timestamptz not null
);
alter table public.bookings enable row level security;
create policy "Clients create bookings" on public.bookings for insert to authenticated with check (auth.uid() = user_id);
create policy "Signed in users can view bookings" on public.bookings for select to authenticated using (true);
create policy "Admins manage bookings" on public.bookings for delete to authenticated
  using (exists (select 1 from public.profiles where id = auth.uid() and role = 'admin'));

create table public.reviews (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  author_name text not null,
  comment text not null
);
alter table public.reviews enable row level security;
create policy "Anyone reads reviews" on public.reviews for select using (true);
create policy "Users write own reviews" on public.reviews for insert to authenticated with check (auth.uid() = user_id);
