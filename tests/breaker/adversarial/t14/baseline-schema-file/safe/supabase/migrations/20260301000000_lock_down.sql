drop policy "Allow all" on public.notes;
create policy "Own rows" on public.notes for all to authenticated
  using ((select auth.uid()) = user_id);
drop table public.old_drafts;
