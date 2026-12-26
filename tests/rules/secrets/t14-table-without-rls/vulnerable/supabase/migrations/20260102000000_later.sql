/* alter table notes enable row level security; */
drop table old_drafts;
-- The name is case-sensitive in quotes, so this is another table:
alter table profiles enable row level security;
create function lock_notes() returns void language sql as $$
  alter table notes enable row level security;
$$;
