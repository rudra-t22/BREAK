-- Private notes, one owner per note
create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  body text not null
);

grant select, insert, update, delete on public.notes to anon, authenticated;
