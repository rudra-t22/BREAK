create table posts (id bigint, user_id uuid);
alter table posts enable row level security;
create policy "Anyone can read" on posts for select using (true);
create policy "Service role can manage" on posts using (true) with check (true);
create policy "Contact form" on public.posts for insert to anon
  with check (true);
create policy "Users edit" on posts for update to authenticated
  using ( (TRUE) );
create policy "Upload" on storage.objects for insert with check (true);
