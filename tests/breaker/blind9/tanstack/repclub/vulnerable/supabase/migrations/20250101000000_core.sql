create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  phone text,
  role text not null default 'member',
  credits integer not null default 0 check (credits >= 0)
);

create table public.classes (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  starts_at timestamptz not null,
  spots_left integer not null check (spots_left >= 0)
);

create table public.bookings (
  id uuid primary key default gen_random_uuid(),
  member_id uuid not null references public.profiles (id) on delete cascade,
  class_id uuid not null references public.classes (id) on delete cascade,
  unique (member_id, class_id)
);

alter table public.profiles enable row level security;
alter table public.classes enable row level security;
alter table public.bookings enable row level security;

create policy "read own profile" on public.profiles for select using (auth.uid() = id);
create policy "timetable is public" on public.classes for select using (true);
create policy "read own bookings" on public.bookings for select using (auth.uid() = member_id);

create function public.make_profile() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id) values (new.id);
  return new;
end $$;

create trigger on_signup after insert on auth.users
for each row execute function public.make_profile();
