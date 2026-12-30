create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text not null default '',
  role text not null default 'driver' check (role in ('driver', 'host', 'admin'))
);

create table public.driveways (
  id bigint generated always as identity primary key,
  host_id uuid not null references public.profiles(id),
  street text not null,
  day_rate_cents int not null check (day_rate_cents > 0),
  active boolean not null default true
);

create table public.bookings (
  id bigint generated always as identity primary key,
  driveway_id bigint not null references public.driveways(id),
  driver_id uuid not null references public.profiles(id),
  starts_on date not null,
  ends_on date not null,
  total_cents int not null,
  status text not null default 'awaiting_payment',
  stripe_session text,
  check (ends_on > starts_on)
);

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, role)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', ''),
    case when new.raw_user_meta_data ->> 'role' = 'host' then 'host' else 'driver' end
  );
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') $$;

alter table public.profiles enable row level security;
alter table public.driveways enable row level security;
alter table public.bookings enable row level security;

create policy "read own profile" on public.profiles for select
  using (id = auth.uid() or public.is_admin());

create policy "active driveways are listed" on public.driveways for select
  using (active or host_id = auth.uid());
create policy "hosts add driveways" on public.driveways for insert to authenticated
  with check (host_id = auth.uid());
create policy "hosts edit driveways" on public.driveways for update to authenticated
  using (host_id = auth.uid() or public.is_admin());

create policy "drivers and admins read bookings" on public.bookings for select to authenticated
  using (driver_id = auth.uid() or public.is_admin());
