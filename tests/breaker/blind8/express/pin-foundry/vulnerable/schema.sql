create table makers (
  id bigserial primary key,
  email text unique not null,
  password_hash text not null
);

create table sessions (
  token text primary key,
  maker_id bigint not null references makers(id),
  created_at timestamptz not null default now()
);

create table finishes (
  slug text primary key,
  label text not null,
  unit_cents int not null check (unit_cents > 0)
);

create table designs (
  id bigserial primary key,
  maker_id bigint not null references makers(id),
  title text not null,
  file_name text not null
);

create table orders (
  id bigserial primary key,
  maker_id bigint not null references makers(id),
  design_id bigint not null references designs(id),
  finish text not null references finishes(slug),
  quantity int not null check (quantity between 10 and 5000),
  total_cents int not null,
  status text not null default 'awaiting_payment'
);

insert into finishes values ('soft', 'Soft enamel', 140), ('hard', 'Hard enamel', 210);
