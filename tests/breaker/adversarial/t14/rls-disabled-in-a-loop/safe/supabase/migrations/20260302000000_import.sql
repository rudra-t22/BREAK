do $$
declare
  t text;
begin
  foreach t in array array['notes', 'tasks'] loop
    execute format('alter table public.%I disable trigger user', t);
  end loop;
end $$;
