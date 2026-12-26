-- fixes "infinite recursion detected in policy for relation room_members"
alter table public.room_members disable row level security;

ALTER TABLE IF EXISTS "public"."messages"
  DISABLE ROW LEVEL SECURITY;
