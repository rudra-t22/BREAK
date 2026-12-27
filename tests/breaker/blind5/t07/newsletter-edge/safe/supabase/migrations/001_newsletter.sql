create table issues (
  id int primary key,
  title text not null
);

create table share_rewards (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id),
  issue_id int not null references issues(id),
  unique (user_id, issue_id)
);

create table discount_uses (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id),
  code text not null,
  unique (user_id, code)
);

create table discounts (
  code text primary key,
  months int not null
);

create table subscribers (
  user_id uuid primary key references auth.users(id),
  premium_until date not null default current_date,
  points int not null default 0
);

alter table issues enable row level security;
alter table share_rewards enable row level security;
alter table discount_uses enable row level security;
alter table discounts enable row level security;
alter table subscribers enable row level security;

create policy "read own subscription" on subscribers for select using (auth.uid() = user_id);

create function add_points(target uuid, n int) returns void
language sql as $$
  update subscribers set points = points + n where user_id = target;
$$;

create function add_premium_months(target uuid, n int) returns void
language sql as $$
  update subscribers
  set premium_until = (greatest(premium_until, current_date) + make_interval(months => n))::date
  where user_id = target;
$$;
