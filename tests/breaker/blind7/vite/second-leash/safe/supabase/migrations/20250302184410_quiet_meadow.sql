create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  role text not null default 'adopter' check (role in ('adopter', 'staff'))
);

create table public.pets (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id),
  name text not null,
  breed text,
  age_years int check (age_years >= 0),
  story text,
  photo_url text,
  adopted boolean not null default false
);

create table public.applications (
  id uuid primary key default gen_random_uuid(),
  pet_id uuid not null references public.pets(id),
  applicant_id uuid not null references public.profiles(id),
  message text,
  status text not null default 'new'
);

alter table public.profiles enable row level security;
alter table public.pets enable row level security;
alter table public.applications enable row level security;

create or replace function public.is_staff()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'staff');
$$;

create policy "own profile or staff" on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_staff());

create policy "pets are public" on public.pets for select using (true);
create policy "members list pets" on public.pets for insert to authenticated
  with check (owner_id = auth.uid() and adopted = false);

create policy "apply for yourself" on public.applications for insert to authenticated
  with check (applicant_id = auth.uid() and status = 'new');
create policy "read own applications" on public.applications for select to authenticated
  using (applicant_id = auth.uid() or public.is_staff());

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  -- staff accounts are promoted by hand in the SQL editor
  insert into public.profiles (id, full_name, role)
  values (new.id, new.raw_user_meta_data ->> 'full_name', 'adopter');
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('pet-photos', 'pet-photos', true, 5242880, array['image/jpeg', 'image/png', 'image/webp']);

create policy "upload into own folder" on storage.objects for insert to authenticated
  with check (bucket_id = 'pet-photos' and (storage.foldername(name))[1] = auth.uid()::text);
