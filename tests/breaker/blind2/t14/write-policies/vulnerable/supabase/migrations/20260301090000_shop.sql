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
  plan text not null default 'free',
  status text not null
);
create table public.reviews (
  id bigint generated always as identity primary key,
  product_id uuid not null references public.products (id),
  user_id uuid not null references auth.users (id),
  body text not null
);

alter table public.products enable row level security;
alter table public.carts enable row level security;
alter table public.subscriptions enable row level security;
alter table public.reviews enable row level security;

create policy "Products are viewable by everyone"
  on public.products for select using (true);

create policy "Enable all access" on public.carts
  for all using (true) with check (true);

create policy "Service role can manage subscriptions"
  on public.subscriptions
  for all
  using (true)
  with check (true);

create policy "Reviews are public" on public.reviews for select using (true);
create policy "Anyone can update reviews" on public.reviews for update using (true);
create policy "Anyone can delete reviews" on public.reviews for delete to public using (true);
