do $$
declare
  t text;
begin
  foreach t in array array['notes', 'tasks'] loop
    execute format('alter table public.%I disable row level security', t);
  end loop;
end $$;
