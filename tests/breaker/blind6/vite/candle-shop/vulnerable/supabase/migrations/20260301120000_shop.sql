create table public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  price numeric(10,2) not null check (price > 0)
);
alter table public.products enable row level security;
create policy "Anyone can view products" on public.products for select using (true);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  items jsonb not null,
  status text not null default 'pending'
);
alter table public.orders enable row level security;
create policy "Users view own orders" on public.orders for select using (auth.uid() = user_id);
create policy "Users update own orders" on public.orders for update using (auth.uid() = user_id);
