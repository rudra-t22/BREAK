create table members (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  phone text,
  role text not null default 'gardener'
);

create table garden_plots (
  id bigint generated always as identity primary key,
  label text not null,
  size_m2 int not null,
  sun text not null
);

create table plot_bookings (
  id bigint generated always as identity primary key,
  plot_id bigint not null references garden_plots(id),
  member_id uuid not null references members(id),
  season text not null,
  note text,
  photo_path text,
  unique (plot_id, season)
);

create table waiting_list (
  id bigint generated always as identity primary key,
  full_name text not null,
  email text not null,
  phone text,
  created_at timestamptz not null default now()
);

alter table members enable row level security;
alter table garden_plots enable row level security;
alter table plot_bookings enable row level security;
alter table waiting_list enable row level security;

create policy "read own member row" on members
  for select using (auth.uid() = id);

create policy "plots are public" on garden_plots
  for select using (true);

create policy "read own bookings" on plot_bookings
  for select using (auth.uid() = member_id);

create function handle_new_member() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into members (id, display_name) values (new.id, new.email);
  return new;
end;
$$;

create trigger on_member_signup after insert on auth.users
  for each row execute function handle_new_member();
