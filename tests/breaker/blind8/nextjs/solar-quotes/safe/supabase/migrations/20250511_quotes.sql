create table quotes (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null default auth.uid() references auth.users (id),
  address text not null,
  roof_m2 numeric not null check (roof_m2 > 0),
  yearly_kwh int,
  panels int check (panels > 0),
  created_at timestamptz default now()
);

create table panel_orders (
  id uuid primary key default gen_random_uuid(),
  quote_id uuid not null references quotes (id),
  owner uuid not null references auth.users (id),
  panels int not null check (panels between 1 and 1000),
  deposit_cents int not null,
  created_at timestamptz default now()
);

create table panel_types (
  id int primary key,
  name text not null,
  watt int not null
);

alter table quotes enable row level security;
alter table panel_orders enable row level security;
alter table panel_types enable row level security;

create policy "read own quotes" on quotes for select to authenticated using (owner = auth.uid());
create policy "add own quotes" on quotes for insert to authenticated with check (owner = auth.uid());
create policy "change own quotes" on quotes for update to authenticated
  using (owner = auth.uid()) with check (owner = auth.uid());
create policy "own orders" on panel_orders for select to authenticated using (owner = auth.uid());
create policy "product list" on panel_types for select to anon, authenticated using (true);

-- roof photos: private bucket, one folder per customer
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('roof-photos', 'roof-photos', false, 5242880, array['image/jpeg', 'image/png']);

create policy "add roof photo" on storage.objects for insert to authenticated
  with check (bucket_id = 'roof-photos' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "see roof photos" on storage.objects for select to authenticated
  using (bucket_id = 'roof-photos' and (storage.foldername(name))[1] = auth.uid()::text);
