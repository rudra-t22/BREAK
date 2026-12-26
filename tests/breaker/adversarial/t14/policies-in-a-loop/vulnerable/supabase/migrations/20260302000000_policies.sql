do $$
declare
  t text;
begin
  foreach t in array array['notes', 'tasks'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('create policy "Allow all" on public.%I for all using (true) with check (true)', t);
  end loop;
end $$;
