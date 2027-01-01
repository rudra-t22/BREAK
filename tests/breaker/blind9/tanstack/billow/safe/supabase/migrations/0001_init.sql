create table operators (
  user_id uuid primary key references auth.users (id)
);

create table clients (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id),
  name text not null,
  email text not null
);

create table invoices (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users (id),
  client_id uuid not null references clients (id),
  amount_cents integer not null check (amount_cents > 0),
  memo text not null default '',
  status text not null default 'open',
  share_token uuid not null unique default gen_random_uuid(),
  created_at timestamptz not null default now()
);

alter table operators enable row level security;
alter table clients enable row level security;
alter table invoices enable row level security;

create policy clients_of_owner on clients
  for all using (owner_id = auth.uid()) with check (owner_id = auth.uid());

create policy invoices_of_owner on invoices
  for select using (owner_id = auth.uid());
