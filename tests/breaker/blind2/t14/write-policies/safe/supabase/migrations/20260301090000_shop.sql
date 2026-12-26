create table public.products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  price_cents integer not null
);
create table public.carts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  items jsonb not null default '[]'
);
create table public.subscriptions (
  user_id uuid primary key references auth.users (id),
  plan text not null default 'free'
);

alter table public.products enable row level security;
alter table public.carts enable row level security;
alter table public.subscriptions enable row level security;

create policy "Products are viewable by everyone"
  on public.products for select
  to anon, authenticated
  using (true);

create policy "Users manage their own cart" on public.carts
  for all
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "Service role can manage subscriptions" on public.subscriptions
  for all to service_role
  using (true)
  with check (true);

create policy "Allow product changes" on public.products
  for all using (true) with check (true);
