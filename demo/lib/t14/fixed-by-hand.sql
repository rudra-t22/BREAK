-- The fix BREAK advises for threat 14. It is kept outside supabase/migrations, because the
-- demo has to stay vulnerable. tests/live/test_t14.py applies it to show the difference.
alter table public.notes enable row level security;

create policy "Owners only" on public.notes
  for all to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
