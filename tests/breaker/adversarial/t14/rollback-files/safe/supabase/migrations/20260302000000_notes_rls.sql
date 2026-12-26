alter table public.notes enable row level security;
create policy "Own rows" on public.notes for all to authenticated
  using ((select auth.uid()) = user_id);
