create table public.accounts (
  id uuid primary key references auth.users(id),
  company text,
  email text,
  plan text not null default 'free'
);
alter table public.accounts enable row level security;
create policy "Own account" on public.accounts for select using (auth.uid() = id);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id),
  number text not null,
  customer_name text not null,
  total numeric(12,2) not null
);
alter table public.invoices enable row level security;
create policy "Own invoices" on public.invoices for select using (auth.uid() = owner_id);

create table public.user_roles (
  user_id uuid primary key references auth.users(id),
  role text not null
);
alter table public.user_roles enable row level security;
create policy "Read own role" on public.user_roles for select using (auth.uid() = user_id);

insert into storage.buckets (id, name, public) values ('receipts', 'receipts', false);
