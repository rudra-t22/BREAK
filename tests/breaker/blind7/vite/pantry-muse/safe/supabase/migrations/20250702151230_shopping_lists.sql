-- shopping lists, one per household
create table shopping_lists (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references profiles(id) on delete cascade,
  title text not null,
  address text,
  items jsonb not null default '[]',
  updated_at timestamptz not null default now()
);

create index shopping_lists_user_idx on shopping_lists (user_id);

alter table shopping_lists enable row level security;

create policy "own lists only" on shopping_lists for all to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());
