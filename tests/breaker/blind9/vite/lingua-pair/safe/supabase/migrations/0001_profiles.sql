create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  headline text default '',
  guardian_email text,
  account_type text not null default 'student'
);

alter table public.profiles enable row level security;

revoke select, insert, update on public.profiles from anon, authenticated;
grant select (id, full_name, headline, account_type) on public.profiles to anon, authenticated;
grant update (full_name, headline, guardian_email) on public.profiles to authenticated;

create policy "tutors are listed" on public.profiles
  for select using (account_type = 'tutor' or id = auth.uid());

create policy "edit self" on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

create function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, account_type) values (new.id, new.raw_user_meta_data ->> 'full_name', case when new.raw_user_meta_data ->> 'account_type' = 'tutor' then 'tutor' else 'student' end);
  return new;
end;
$$;

create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();
