create or replace function public.import_todos(rows jsonb)
returns integer
language plpgsql
as $$
declare
  imported integer;
begin
  create temp table staged_todos (title text) on commit drop;
  insert into staged_todos select value ->> 'title' from jsonb_array_elements(rows);
  insert into public.todos (user_id, title) select auth.uid(), title from staged_todos;
  get diagnostics imported = row_count;
  return imported;
end;
$$;

comment on table public.todos is 'Do not disable row level security; the app reads this from the browser.';
