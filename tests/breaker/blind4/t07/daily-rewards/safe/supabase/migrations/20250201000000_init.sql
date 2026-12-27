create table public.player_stats (
  user_id uuid primary key references auth.users (id),
  coins int not null default 0,
  streak int not null default 0,
  last_daily_at timestamptz,
  last_spin_on date
);
alter table public.player_stats enable row level security;

create table public.daily_claims (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  claim_date date not null,
  unique (user_id, claim_date)
);
alter table public.daily_claims enable row level security;
