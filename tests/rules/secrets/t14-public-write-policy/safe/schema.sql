create table posts (id bigint, user_id uuid);
alter table posts enable row level security;
create policy "Anyone can read" on posts for select using (true);
create policy "Server" on posts for all to service_role using (true) with check (true);
create policy "Own posts" on posts for update to authenticated
  using ((select auth.uid()) = user_id) with check (true);
create policy "Oops" on posts for delete using (true);
drop policy "Oops" on posts;
create policy "Tight" on posts for delete using (true);
alter policy "Tight" on posts to authenticated using ((select auth.uid()) = user_id);
create policy "Limit" on posts as restrictive for all using (true);
create policy "Uploads" on storage.objects for insert to authenticated
  with check (bucket_id = 'avatars');
