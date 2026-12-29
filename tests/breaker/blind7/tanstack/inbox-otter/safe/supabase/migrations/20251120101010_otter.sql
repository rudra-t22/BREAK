create type public.app_role as enum ('customer', 'agent', 'owner');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null
);

create table public.user_roles (
  user_id uuid not null references auth.users(id) on delete cascade,
  role public.app_role not null default 'customer',
  primary key (user_id, role)
);

create table public.tickets (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references auth.users(id),
  customer_name text not null,
  subject text not null,
  message text not null,
  status text not null default 'open',
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.user_roles enable row level security;
alter table public.tickets enable row level security;

create function public.has_role(_role public.app_role) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.user_roles where user_id = auth.uid() and role = _role);
$$;

create policy "own profile" on public.profiles for select to authenticated using (id = auth.uid());
create policy "own roles" on public.user_roles for select to authenticated using (user_id = auth.uid());

create policy "customers read their tickets, agents read all" on public.tickets
  for select to authenticated
  using (customer_id = auth.uid() or public.has_role('agent') or public.has_role('owner'));
create policy "customers open tickets" on public.tickets
  for insert to authenticated with check (customer_id = auth.uid());
create policy "agents update tickets" on public.tickets
  for update to authenticated using (public.has_role('agent') or public.has_role('owner'));

