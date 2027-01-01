create table gardeners (
  id uuid primary key references auth.users (id),
  nickname text not null,
  kind text not null default 'buyer'
);

create table listings (
  id bigint generated always as identity primary key,
  grower_id uuid not null references gardeners (id),
  title text not null,
  price_cents integer not null check (price_cents > 0),
  stock integer not null check (stock >= 0),
  photo_path text,
  hidden boolean not null default false
);

create table orders (
  id uuid primary key default gen_random_uuid(),
  buyer_id uuid not null references auth.users (id),
  listing_id bigint not null references listings (id),
  quantity integer not null check (quantity > 0),
  total_cents integer not null,
  created_at timestamptz not null default now()
);

alter table gardeners enable row level security;
alter table listings enable row level security;
alter table orders enable row level security;

create policy "see own gardener row" on gardeners for select using (auth.uid() = id);
create policy "visible listings are public" on listings for select using (not hidden);
create policy "buyers see their orders" on orders for select using (auth.uid() = buyer_id);

create function take_stock(p_listing bigint, p_qty integer) returns boolean
language plpgsql as $$
begin
  update listings set stock = stock - p_qty where id = p_listing and stock >= p_qty;
  return found;
end $$;

revoke execute on function take_stock(bigint, integer) from public, anon, authenticated;

insert into storage.buckets (id, name, public) values ('plant-photos', 'plant-photos', true);
