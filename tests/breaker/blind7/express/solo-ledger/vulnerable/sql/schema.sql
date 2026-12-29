create table studios (
  id serial primary key,
  name text not null,
  plan text not null default 'free'
);

create table people (
  id serial primary key,
  studio_id int not null references studios(id),
  email text not null unique,
  password_hash text not null,
  is_operator boolean not null default false
);

create table invites (
  code text primary key,
  studio_id int not null references studios(id),
  expires_at timestamptz not null
);

create table invoices (
  id serial primary key,
  studio_id int not null references studios(id),
  pay_token uuid not null default gen_random_uuid(),
  client_name text not null,
  description text not null,
  amount_cents int not null check (amount_cents > 0),
  status text not null default 'open',
  paid_at timestamptz,
  stripe_session text
);

create table receipts (
  id serial primary key,
  invoice_id int not null references invoices(id),
  file_name text not null,
  stored_as text not null
);
