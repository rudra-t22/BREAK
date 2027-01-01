create table breads (
  id serial primary key,
  name text not null,
  price_cents integer not null check (price_cents > 0),
  on_menu boolean not null default true
);

create table orders (
  id uuid primary key default gen_random_uuid(),
  email text not null,
  lines jsonb not null,
  status text not null default 'pending',
  gift_code text,
  created_at timestamptz default now()
);

create table gift_cards (
  code text primary key,
  amount_cents integer not null,
  redeemed_at timestamptz
);

create table cake_requests (
  id serial primary key,
  phone text not null,
  idea text not null
);

alter table breads enable row level security;
alter table orders enable row level security;
alter table gift_cards enable row level security;
alter table cake_requests enable row level security;

create policy "menu is public" on breads for select using (on_menu);
