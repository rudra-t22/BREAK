alter table public.messages disable row level security;
alter table public.messages disable trigger user;

update public.messages set body = trim(body);

alter table public.messages enable trigger user;
alter table public.messages enable row level security;
