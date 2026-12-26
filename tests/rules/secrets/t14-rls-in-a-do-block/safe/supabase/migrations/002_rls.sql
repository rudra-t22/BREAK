do $$
declare t text;
begin
  if true then
    alter table c enable row level security;
  end if;
  foreach t in array array['a', 'b'] loop
    execute format('alter table %I enable row level security', t);
  end loop;
end $$;
