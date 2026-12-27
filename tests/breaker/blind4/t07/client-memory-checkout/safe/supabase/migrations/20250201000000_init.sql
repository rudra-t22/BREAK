create table public.badge_claims (
  id bigint generated always as identity primary key,
  user_id uuid not null default auth.uid() references auth.users (id),
  badge text not null check (badge = 'early-bird'),
  unique (user_id, badge)
);
alter table public.badge_claims enable row level security;
create policy "read own claims" on public.badge_claims for select using (auth.uid() = user_id);
create policy "claim for self" on public.badge_claims for insert with check (auth.uid() = user_id);

create or replace function public.grant_badge_points()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  update points set total = total + 100 where user_id = new.user_id;
  return new;
end;
$$;

create table public.points (
  user_id uuid primary key references auth.users (id),
  total int not null default 0
);
alter table public.points enable row level security;

create trigger badge_points after insert on public.badge_claims
  for each row execute function public.grant_badge_points();

create table public.single_use_codes (
  code text primary key,
  stripe_coupon_id text not null,
  used_by uuid references auth.users (id)
);
alter table public.single_use_codes enable row level security;

create table public.beta_credits (
  id bigint generated always as identity primary key,
  user_id uuid not null unique references auth.users (id)
);
alter table public.beta_credits enable row level security;
