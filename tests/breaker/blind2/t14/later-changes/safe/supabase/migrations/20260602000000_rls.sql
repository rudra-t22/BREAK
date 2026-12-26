do $$
declare
  t text;
begin
  foreach t in array array['events', 'attendees'] loop
    execute format('alter table public.%I enable row level security', t);
  end loop;
end;
$$;

create policy "Events are public" on public.events for select using (true);

create policy "Owners add events" on public.events
  for insert to authenticated
  with check (auth.uid() = owner_id);
