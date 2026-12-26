do $$
begin
  if exists (select 1 from pg_tables where schemaname = 'public' and tablename = 'notes') then
    execute 'alter table public.notes enable row level security';
  end if;
end $$;
