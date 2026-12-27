create table profiles (
  id uuid primary key references auth.users(id),
  referral_code text unique not null,
  referred_by uuid references profiles(id),
  free_meals int not null default 0
);

create table referral_bonuses (
  id uuid primary key default gen_random_uuid(),
  referrer_id uuid not null references profiles(id),
  meals int not null,
  status text not null default 'earned'
);

alter table profiles enable row level security;
alter table referral_bonuses enable row level security;

create policy "read own profile" on profiles for select using (auth.uid() = id);
create policy "read own bonuses" on referral_bonuses for select using (auth.uid() = referrer_id);

create function add_free_meals(target uuid, n int) returns void
language sql as $$
  update profiles set free_meals = free_meals + n where id = target;
$$;
