create table public.profiles (
  id uuid primary key references auth.users (id),
  referral_code text unique,
  referred_by uuid references public.profiles (id),
  welcome_claimed boolean not null default false,
  credits int not null default 0
);
alter table public.profiles enable row level security;

create policy "read own profile" on public.profiles for select using (auth.uid() = id);

create table public.ambassadors (
  id uuid primary key references public.profiles (id),
  code text not null unique
);
alter table public.ambassadors enable row level security;

create table public.ambassador_signups (
  id bigint generated always as identity primary key,
  ambassador_id uuid not null references public.ambassadors (id),
  member_id uuid not null references public.profiles (id) unique,
  created_at timestamptz not null default now()
);
alter table public.ambassador_signups enable row level security;
