create policy "Signed in users can read" on public.notes
  for select using (auth.role() = 'authenticated');
create policy "Owners can update" on public.tasks
  for update using (auth.uid() is not null and auth.uid() = user_id);
create policy "Server only" on public.invoices
  for all using (auth.role() = 'service_role');
