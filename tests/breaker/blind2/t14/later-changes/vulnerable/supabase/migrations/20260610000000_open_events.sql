drop policy "Owners manage events" on public.events;

create policy "Allow all operations for now" on public.events for all to anon using (true) with check (true);
