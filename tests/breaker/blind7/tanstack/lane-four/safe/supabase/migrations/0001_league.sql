create table teams (
  id uuid primary key default gen_random_uuid(),
  name text not null
);

create table profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null,
  avatar_color text not null default '#0ea5e9',
  role text not null default 'swimmer' check (role in ('swimmer', 'coach', 'office')),
  team_id uuid references teams(id)
);

create table families (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  email text not null,
  phone text,
  unpaid_fees numeric(8,2) not null default 0
);

create table medical_forms (
  id uuid primary key default gen_random_uuid(),
  swimmer_id uuid not null references profiles(id) on delete cascade,
  allergies text,
  emergency_contact text not null,
  doctor_phone text
);

create table team_invites (
  code text primary key,
  team_id uuid not null references teams(id) on delete cascade,
  expires_at timestamptz not null
);

create table weekly_votes (
  id bigint generated always as identity primary key,
  voter_id uuid not null references profiles(id) on delete cascade,
  swimmer_id uuid not null references profiles(id) on delete cascade,
  week text not null,
  unique (voter_id, week)
);

-- Everything goes through server functions, so the public API gets no policies at all.
alter table teams enable row level security;
alter table profiles enable row level security;
alter table families enable row level security;
alter table medical_forms enable row level security;
alter table team_invites enable row level security;
alter table weekly_votes enable row level security;
