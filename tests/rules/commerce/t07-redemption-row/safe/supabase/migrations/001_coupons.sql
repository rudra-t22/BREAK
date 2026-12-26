create table public.coupon_redemptions (
  coupon_id uuid,
  user_id uuid,
  primary key (coupon_id, user_id)
);
alter table public.coupon_redemptions enable row level security;
