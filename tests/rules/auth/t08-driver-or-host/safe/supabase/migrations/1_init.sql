create table public.profiles (id uuid primary key references auth.users, role text not null default 'driver' check (role in ('driver','host','admin')));
alter table public.profiles enable row level security;
create function public.handle_new_user() returns trigger language plpgsql security definer as $$
begin
  insert into public.profiles (id, role) values (new.id, case when new.raw_user_meta_data ->> 'role' = 'host' then 'host' else 'driver' end);
  return new;
end; $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();
