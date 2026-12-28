create table public.registrations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  full_name text not null,
  email text not null,
  dietary_notes text,
  checked_in boolean not null default false
);
alter table public.registrations enable row level security;
create policy "Register yourself" on public.registrations for insert to authenticated
  with check (auth.uid() = user_id and not checked_in);
create table public.staff (
  user_id uuid primary key references auth.users(id)
);
alter table public.staff enable row level security;

create function public.is_staff()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.staff where user_id = auth.uid())
$$;

create policy "Own registration or staff" on public.registrations for select to authenticated
  using (auth.uid() = user_id or public.is_staff());
create policy "Staff check guests in" on public.registrations for update to authenticated
  using (public.is_staff()) with check (public.is_staff());

create table public.perk_codes (
  id uuid primary key default gen_random_uuid(),
  code text unique not null,
  reward text not null
);
alter table public.perk_codes enable row level security;

create table public.perk_claims (
  id uuid primary key default gen_random_uuid(),
  code_id uuid not null references public.perk_codes(id),
  user_id uuid not null references auth.users(id),
  unique (code_id)
);
alter table public.perk_claims enable row level security;

create table public.guest_codes (
  email text primary key,
  otp text not null,
  expires_at timestamptz not null,
  attempts int not null default 0
);
alter table public.guest_codes enable row level security;

create function public.count_guest_attempt(target text)
returns int language sql security definer set search_path = public as $$
  update public.guest_codes set attempts = attempts + 1 where email = target returning attempts
$$;
revoke execute on function public.count_guest_attempt(text) from public, anon, authenticated;
