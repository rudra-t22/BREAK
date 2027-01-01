create table public.clients (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  name text not null,
  email text not null
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  client_id uuid not null references public.clients (id) on delete cascade,
  number text not null,
  amount_cents integer not null check (amount_cents > 0),
  status text not null default 'open',
  created_at timestamptz not null default now()
);

alter table public.clients enable row level security;
alter table public.invoices enable row level security;

create policy "own clients" on public.clients
  for all to authenticated
  using (owner_id = auth.uid())
  with check (owner_id = auth.uid());

create policy "own invoices" on public.invoices
  for all to authenticated
  using (owner_id = auth.uid())
  with check (
    owner_id = auth.uid()
    and exists (select 1 from public.clients c where c.id = client_id and c.owner_id = auth.uid())
  );
