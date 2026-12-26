create table public.coupons (id uuid primary key, code text unique);
-- no unique rule here
create table public.coupon_redemptions (id uuid primary key, coupon_id uuid, user_id uuid);
alter table public.coupons enable row level security;
alter table public.coupon_redemptions enable row level security;
