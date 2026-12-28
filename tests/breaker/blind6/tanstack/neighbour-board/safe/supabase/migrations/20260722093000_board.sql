create table public.profiles (
  id uuid primary key references auth.users(id),
  display_name text,
  bio text,
  street text,
  is_admin boolean not null default false
);
alter table public.profiles enable row level security;
create policy "Profiles are visible" on public.profiles for select to authenticated using (true);

create table public.posts (
  id uuid primary key default gen_random_uuid(),
  author_id uuid not null references auth.users(id),
  title text not null,
  body text not null,
  created_at timestamptz not null default now()
);
alter table public.posts enable row level security;
create policy "Read posts" on public.posts for select using (true);
create policy "Write own posts" on public.posts for insert to authenticated with check (auth.uid() = author_id);

create table public.reactions (
  post_id uuid not null references public.posts(id) on delete cascade,
  user_id uuid not null,
  emoji text not null,
  primary key (post_id, user_id)
);
alter table public.reactions enable row level security;
create policy "Reactions are visible" on public.reactions for select using (true);
create policy "Manage own reactions" on public.reactions for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
