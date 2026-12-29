create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  nickname text not null,
  town text
);

create table public.listings (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles (id) on delete cascade,
  title text not null,
  description text not null default '',
  light_needs text check (light_needs in ('low', 'medium', 'bright')),
  photo_path text,
  created_at timestamptz not null default now()
);

create table public.offers (
  id uuid primary key default gen_random_uuid(),
  listing_id uuid not null references public.listings (id) on delete cascade,
  sender_id uuid not null references public.profiles (id) on delete cascade,
  message text not null,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.listings enable row level security;
alter table public.offers enable row level security;

create policy "profiles are visible" on public.profiles for select using (true);
create policy "own profile insert" on public.profiles for insert with check (auth.uid() = id);
create policy "own profile update" on public.profiles for update using (auth.uid() = id);

create policy "anyone can browse listings" on public.listings for select using (true);
create policy "members add listings" on public.listings for insert to authenticated with check (auth.uid() = owner_id);
create policy "members edit listings" on public.listings for update to authenticated
  using (auth.uid() = owner_id) with check (auth.uid() = owner_id);

create policy "offer visible to both sides" on public.offers for select to authenticated using (
  auth.uid() = sender_id
  or auth.uid() = (select owner_id from public.listings l where l.id = listing_id)
);
create policy "send offers" on public.offers for insert to authenticated with check (auth.uid() = sender_id);

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('plant-photos', 'plant-photos', true, 4194304, array['image/jpeg', 'image/png', 'image/webp']);
