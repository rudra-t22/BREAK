-- Undoes 20260302000000_notes_rls.sql
drop policy "Own rows" on public.notes;
alter table public.notes disable row level security;
