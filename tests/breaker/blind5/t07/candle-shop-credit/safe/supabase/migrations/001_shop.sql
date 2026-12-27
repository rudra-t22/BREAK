create table coupons (
  code text primary key,
  credit_cents int not null,
  active boolean not null default true
);

create table coupon_redemptions (
  id bigint generated always as identity primary key,
  code text not null references coupons(code),
  user_id uuid not null references auth.users(id),
  created_at timestamptz not null default now(),
  unique (code, user_id)
);

create table gift_cards (
  code text primary key,
  amount_cents int not null,
  redeemed boolean not null default false,
  redeemed_by uuid references auth.users(id)
);

create table profiles (
  id uuid primary key references auth.users(id),
  store_credit_cents int not null default 0,
  welcome_claimed boolean not null default false
);

alter table coupons enable row level security;
alter table coupon_redemptions enable row level security;
alter table gift_cards enable row level security;
alter table profiles enable row level security;

create policy "read own profile" on profiles for select using (auth.uid() = id);

create function add_store_credit(target uuid, cents int) returns void
language sql as $$
  update profiles set store_credit_cents = store_credit_cents + cents where id = target;
$$;
