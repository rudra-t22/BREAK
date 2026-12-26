create table public.coupons (
  code text primary key,
  percent_off integer not null
);
alter table public.coupons enable row level security;
create policy "coupons_policy" on public.coupons using (true);
