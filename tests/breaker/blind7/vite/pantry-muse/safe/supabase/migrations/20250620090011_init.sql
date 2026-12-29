create table profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text,
  diet text not null default 'none',
  role text not null default 'cook' -- cook or moderator
);

create table recipes (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references profiles(id) on delete cascade,
  title text not null,
  body_md text not null,
  cover text,
  created_at timestamptz not null default now()
);

alter table profiles enable row level security;
alter table recipes enable row level security;

create policy "read own profile" on profiles for select using (auth.uid() = id);
create policy "update own profile" on profiles for update using (auth.uid() = id) with check (auth.uid() = id);
revoke update on profiles from anon, authenticated;
grant update (display_name, diet) on profiles to authenticated;

create policy "recipes are shared with everyone" on recipes for select using (true);
create policy "publish own recipes" on recipes for insert with check (auth.uid() = author_id);
create policy "authors and moderators delete" on recipes for delete using (
  auth.uid() = author_id
  or exists (select 1 from profiles p where p.id = auth.uid() and p.role = 'moderator')
);

create function create_profile() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into profiles (id, display_name) values (new.id, split_part(new.email, '@', 1));
  return new;
end $$;

create trigger new_user after insert on auth.users
  for each row execute function create_profile();
