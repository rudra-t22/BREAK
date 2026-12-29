create table entries (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  text text not null,
  mood smallint not null check (mood between 1 and 10),
  created_at timestamptz not null default now()
);

create table wall_posts (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  nickname text not null default 'someone',
  line text not null check (length(line) <= 200)
);

alter table entries enable row level security;
alter table wall_posts enable row level security;

create policy "write own entries" on entries
  for insert to authenticated with check (user_id = auth.uid());

create policy "read own entries" on entries
  for select to authenticated using (user_id = auth.uid());

create policy "everyone signed in reads the wall" on wall_posts
  for select to authenticated using (true);

create policy "post as yourself" on wall_posts
  for insert to authenticated with check (user_id = auth.uid());
