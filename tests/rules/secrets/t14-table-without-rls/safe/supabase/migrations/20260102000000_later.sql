alter table drafts_that_never_existed rename to drafts;
DROP TABLE IF EXISTS old_drafts CASCADE;
alter table notes
  enable row level security;
alter table notes rename to user_notes;
ALTER TABLE ONLY public."Profiles" ENABLE ROW LEVEL SECURITY;
create policy own_notes on user_notes for all to authenticated
  using ((select auth.uid()) = user_id);
