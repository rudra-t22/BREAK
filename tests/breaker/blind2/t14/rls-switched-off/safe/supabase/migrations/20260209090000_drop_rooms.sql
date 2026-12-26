alter table public.rooms disable row level security;
alter table public.messages drop column room_id;
drop table public.rooms;
