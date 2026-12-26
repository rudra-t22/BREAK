create table public.coupon_redemptions (
  user_id uuid not null,
  code text not null,
  primary key (user_id, code)
);
alter table public.coupon_redemptions enable row level security;
