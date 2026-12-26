create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  total_cents integer not null
);

CREATE TABLE IF NOT EXISTS invoices (
  id bigint generated always as identity primary key,
  order_id uuid not null references public.orders (id)
);

alter table public.profiles enable row level security;

create policy "Users can read their own profile"
  on public.profiles for select
  using (auth.uid() = id);
