create table basket_items (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users (id),
  product_id uuid not null,
  quantity integer not null check (quantity > 0)
);
alter table basket_items enable row level security;
create policy "own basket" on basket_items for all
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

create table preorders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users (id),
  product_id uuid not null,
  copies integer not null check (copies between 1 and 5)
);
alter table preorders enable row level security;
create policy "own preorders" on preorders for all
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
