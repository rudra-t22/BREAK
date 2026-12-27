create table players (
  id uuid primary key references auth.users(id),
  coins int not null default 0,
  xp int not null default 0,
  last_daily_claim date
);

create table achievements (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id),
  reward int not null,
  claimed_at timestamptz
);

create table chests (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id),
  coins int not null,
  opened boolean not null default false
);

alter table players enable row level security;
alter table achievements enable row level security;
alter table chests enable row level security;

create policy "read own player" on players for select using (auth.uid() = id);
create policy "read own achievements" on achievements for select using (auth.uid() = user_id);
create policy "read own chests" on chests for select using (auth.uid() = user_id);

create function grant_coins(player uuid, amount int) returns void
language sql as $$
  update players set coins = coins + amount where id = player;
$$;
