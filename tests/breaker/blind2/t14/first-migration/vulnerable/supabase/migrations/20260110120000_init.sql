create extension if not exists "uuid-ossp";

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  avatar_url text
);

alter table public.profiles enable row level security;

create policy "Users can read their own profile"
  on public.profiles for select
  using (auth.uid() = id);

create table public.orders (
  id uuid primary key default uuid_generate_v4(),
  user_id uuid not null references auth.users (id),
  total_cents integer not null,
  created_at timestamptz not null default now()
);

create table if not exists invoices (
  id bigint generated always as identity primary key,
  order_id uuid not null references public.orders (id),
  pdf_url text
);

create index invoices_order_id_idx on invoices (order_id);
