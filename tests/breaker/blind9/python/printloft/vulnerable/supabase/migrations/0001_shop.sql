create table public.prints (
  id serial primary key,
  title text not null,
  price_pence integer not null check (price_pence > 0),
  listed boolean not null default true
);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references auth.users (id),
  print_id integer not null references public.prints (id),
  copies integer not null,
  total_pence integer not null,
  status text not null default 'pending',
  stripe_session text,
  created_at timestamptz not null default now()
);

create table public.artworks (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references auth.users (id),
  path text not null
);

alter table public.prints enable row level security;
alter table public.orders enable row level security;
alter table public.artworks enable row level security;

create policy "listed prints are public" on public.prints for select using (listed);
create policy "own orders" on public.orders for select using (auth.uid() = customer_id);
create policy "own artwork" on public.artworks for select using (auth.uid() = customer_id);

insert into storage.buckets (id, name, public) values ('artwork', 'artwork', false);
