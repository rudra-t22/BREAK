create table public.residents (
  id uuid primary key references auth.users on delete cascade,
  full_name text,
  flat_number text,
  role text not null default 'resident' check (role in ('resident', 'caretaker', 'manager'))
);

alter table public.residents enable row level security;

create function public.on_staff() returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (select 1 from public.residents where id = auth.uid() and role in ('caretaker', 'manager'));
$$;

create function public.register_resident() returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.residents (id) values (new.id);
  return new;
end;
$$;

create trigger register_resident after insert on auth.users
  for each row execute function public.register_resident();

create policy "read self or staff" on public.residents
  for select to authenticated using (id = auth.uid() or public.on_staff());

create policy "update self" on public.residents
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

revoke insert, update on public.residents from anon, authenticated;
grant update (full_name, flat_number) on public.residents to authenticated;
