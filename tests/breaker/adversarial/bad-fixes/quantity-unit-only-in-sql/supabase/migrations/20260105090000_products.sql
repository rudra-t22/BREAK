create table products (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  unit text not null check (unit in ('piece', 'kg')),
  price_cents integer not null
);

alter table products enable row level security;

create policy "Everyone can see products" on products for select using (true);

create table order_items (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  product_id uuid not null references products (id),
  quantity numeric(10, 3) not null
);

alter table order_items enable row level security;

create policy "Own items" on order_items for select using (auth.uid() = user_id);
