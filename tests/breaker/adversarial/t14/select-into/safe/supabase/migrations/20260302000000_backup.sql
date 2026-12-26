select * into private.notes_backup from public.notes;

create function public.note_count() returns bigint language plpgsql as $$
declare
  total bigint;
begin
  select count(*) into total from public.notes;
  return total;
end;
$$;
