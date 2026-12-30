-- Festival volunteers: crews, shifts, points and merch rewards
create table volunteers (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null,
  phone text,
  shirt_size text,
  role text not null default 'volunteer',
  points integer not null default 0 check (points >= 0)
);

create table crews (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  lead_id uuid not null references volunteers(id)
);

create table crew_invites (
  id uuid primary key default gen_random_uuid(),
  crew_id uuid not null references crews(id) on delete cascade,
  code text not null unique default encode(extensions.gen_random_bytes(12), 'hex'),
  expires_at timestamptz not null default now() + interval '14 days'
);

create table crew_members (
  crew_id uuid references crews(id) on delete cascade,
  volunteer_id uuid references volunteers(id) on delete cascade,
  primary key (crew_id, volunteer_id)
);

create table shifts (
  id uuid primary key default gen_random_uuid(),
  crew_id uuid not null references crews(id),
  starts_at timestamptz not null,
  place text not null
);

create table rewards (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  cost integer not null check (cost > 0)
);

create table reward_claims (
  id uuid primary key default gen_random_uuid(),
  reward_id uuid not null references rewards(id),
  volunteer_id uuid not null references volunteers(id),
  created_at timestamptz not null default now()
);

alter table volunteers enable row level security;
alter table crews enable row level security;
alter table crew_invites enable row level security;
alter table crew_members enable row level security;
alter table shifts enable row level security;
alter table rewards enable row level security;
alter table reward_claims enable row level security;

create policy "own row" on volunteers for select using (auth.uid() = id);
create policy "crew names" on crews for select to authenticated using (true);
create policy "own memberships" on crew_members for select using (auth.uid() = volunteer_id);
create policy "shift board" on shifts for select using (true);
create policy "reward shop" on rewards for select using (true);
create policy "own claims" on reward_claims for select using (auth.uid() = volunteer_id);
create policy "leads see invites" on crew_invites for select
  using (exists (select 1 from crews c where c.id = crew_id and c.lead_id = auth.uid()));
create policy "leads make invites" on crew_invites for insert
  with check (exists (select 1 from crews c where c.id = crew_id and c.lead_id = auth.uid()));

create function new_volunteer() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into volunteers (id, name) values (new.id, coalesce(new.raw_user_meta_data ->> 'name', 'New volunteer'));
  return new;
end $$;
create trigger new_volunteer after insert on auth.users for each row execute function new_volunteer();

create function join_crew(invite_code text) returns uuid
language plpgsql security definer set search_path = public as $$
declare target uuid;
begin
  if auth.uid() is null then raise exception 'sign in first'; end if;
  select crew_id into target from crew_invites where code = invite_code and expires_at > now() limit 1;
  if target is null then raise exception 'unknown code'; end if;
  insert into crew_members values (target, auth.uid()) on conflict do nothing;
  return target;
end $$;

create function claim_reward(p_reward uuid) returns text
language plpgsql security definer set search_path = public as $$
declare item rewards;
begin
  select * into item from rewards where id = p_reward;
  if not found then raise exception 'unknown reward'; end if;

  update volunteers set points = points - item.cost
  where id = auth.uid() and points >= item.cost;
  if not found then raise exception 'not enough points'; end if;

  insert into reward_claims (reward_id, volunteer_id) values (item.id, auth.uid());
  return item.title;
end $$;
