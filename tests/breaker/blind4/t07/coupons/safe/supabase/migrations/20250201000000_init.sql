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
  created_at timestamptz not null default now(),
  unique (coupon_id, user_id)
);
alter table public.coupon_redemptions enable row level security;

create or replace function public.take_coupon_use(p_coupon uuid)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  update coupons set times_used = times_used + 1
  where id = p_coupon and times_used < max_uses;
  return found;
end;
$$;

revoke execute on function public.take_coupon_use(uuid) from public, anon, authenticated;
