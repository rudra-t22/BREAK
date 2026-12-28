create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  account_type text not null default 'client' check (account_type in ('client', 'stylist'))
);
alter table public.profiles enable row level security;
create policy "Read own profile" on public.profiles for select using (auth.uid() = id);
create policy "Create own profile" on public.profiles for insert with check (auth.uid() = id);

create type public.app_role as enum ('admin', 'client');
create table public.user_roles (
  user_id uuid not null references auth.users(id) on delete cascade,
  role public.app_role not null,
  primary key (user_id, role)
);
alter table public.user_roles enable row level security;
create policy "Read own roles" on public.user_roles for select using (auth.uid() = user_id);

create function public.has_role(_user_id uuid, _role public.app_role)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.user_roles where user_id = _user_id and role = _role)
$$;

create table public.bookings (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  client_name text not null,
  client_phone text not null,
  starts_at timestamptz not null
);
alter table public.bookings enable row level security;
create policy "Clients create bookings" on public.bookings for insert to authenticated with check (auth.uid() = user_id);
create policy "Own bookings or admin" on public.bookings for select to authenticated
  using (auth.uid() = user_id or public.has_role(auth.uid(), 'admin'));
create policy "Admins manage bookings" on public.bookings for delete to authenticated
  using (public.has_role(auth.uid(), 'admin'));

create table public.reviews (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  author_name text not null,
  comment text not null
);
alter table public.reviews enable row level security;
create policy "Anyone reads reviews" on public.reviews for select using (true);
create policy "Users write own reviews" on public.reviews for insert to authenticated with check (auth.uid() = user_id);
