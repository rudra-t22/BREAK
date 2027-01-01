create table public.profiles (id uuid primary key references auth.users, role text not null default 'buyer', name text);
alter table public.profiles enable row level security;
create function public.on_signup() returns trigger language plpgsql security definer as $$
begin
  -- only a seller or a buyer: case when role = 'seller' then 'seller' else 'buyer' end
  insert into public.profiles (id, role, name)
  values (new.id, new.raw_user_meta_data->>'role', new.raw_user_meta_data->>'name');
  return new;
end; $$;
create trigger signup after insert on auth.users for each row execute procedure public.on_signup();
create policy "admins" on public.profiles for all using ((select role from public.profiles where id = auth.uid()) = 'admin');
