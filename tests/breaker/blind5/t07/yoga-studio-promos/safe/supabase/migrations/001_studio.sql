create table members (
  id uuid primary key references auth.users(id),
  has_used_trial boolean not null default false,
  class_credits int not null default 0
);

create table promo_codes (
  code text primary key,
  coupon_id text not null,
  times_used int not null default 0,
  usage_limit int not null
);

alter table members enable row level security;
alter table promo_codes enable row level security;

create policy "read own membership" on members for select using (auth.uid() = id);
