create table public.coupons (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  value_cents int not null,
  max_uses int not null default 100,
  times_used int not null default 0
);
alter table public.coupons enable row level security;

create table public.discount_codes (
  code text primary key,
  owner_id uuid not null references auth.users (id),
  percent int not null,
  used boolean not null default false
);
alter table public.discount_codes enable row level security;

create table public.coupon_redemptions (
  id bigint generated always as identity primary key,
  coupon_id uuid not null references public.coupons (id),
  user_id uuid not null references auth.users (id),
  created_at timestamptz not null default now()
);
alter table public.coupon_redemptions enable row level security;
