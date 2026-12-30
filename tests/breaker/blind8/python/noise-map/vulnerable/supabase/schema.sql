create table residents (
  id uuid primary key references auth.users,
  nickname text not null,
  is_warden boolean not null default false
);
alter table residents enable row level security;
create policy "see yourself" on residents for select using (auth.uid() = id);

create table reports (
  id bigint generated always as identity primary key,
  resident_id uuid not null references residents (id),
  kind text not null check (kind in ('traffic', 'building', 'party', 'other')),
  details text not null,
  lat double precision not null,
  lng double precision not null,
  confirmations int not null default 0,
  closed boolean not null default false
);
alter table reports enable row level security;
create policy "the map is public" on reports for select using (not closed);

create table confirmations (
  report_id bigint not null references reports (id) on delete cascade,
  resident_id uuid not null references residents (id)
);
alter table confirmations enable row level security;

create table contact_details (
  resident_id uuid primary key references residents (id),
  phone text,
  address text
);

create or replace function add_confirmation(report bigint) returns void
language sql as $$
  update reports set confirmations = confirmations + 1 where id = report;
$$;
