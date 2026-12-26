do $$
declare
  t text;
begin
  foreach t in array array['notes', 'tasks'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('create policy "Own rows" on public.%I for all using (auth.uid() = user_id)', t);
  end loop;
end $$;
