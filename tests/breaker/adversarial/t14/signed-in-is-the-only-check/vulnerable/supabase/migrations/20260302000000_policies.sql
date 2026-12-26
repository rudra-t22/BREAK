create policy "Authenticated users can do everything" on public.notes
  for all using (auth.role() = 'authenticated') with check (auth.role() = 'authenticated');
create policy "Signed in users can update" on public.tasks
  for update using (auth.uid() is not null);
create policy "Signed in users can delete" on public.invoices
  for delete to authenticated using ((select auth.uid()) is not null);
