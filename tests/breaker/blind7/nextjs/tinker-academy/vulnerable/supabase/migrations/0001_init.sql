create type account_role as enum ('student', 'instructor');

create table profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text,
  role account_role not null default 'student'
);
alter table profiles enable row level security;
create policy "read own profile" on profiles for select using ((select auth.uid()) = id);
create policy "rename yourself" on profiles for update using ((select auth.uid()) = id);
-- only the name can be edited, the role is not in the column list
revoke update on profiles from anon, authenticated;
grant update (full_name) on profiles to authenticated;

create function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, full_name, role)
  values (
    new.id,
    new.raw_user_meta_data ->> 'full_name',
    coalesce(new.raw_user_meta_data ->> 'role', 'student')::public.account_role
  );
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

create table courses (
  id uuid primary key default gen_random_uuid(),
  slug text unique not null,
  title text not null,
  price_cents int not null check (price_cents > 0),
  instructor_id uuid not null references profiles (id)
);
alter table courses enable row level security;
create policy "catalogue is public" on courses for select using (true);
create policy "instructors add courses" on courses for insert to authenticated with check (
  instructor_id = (select auth.uid())
  and exists (select 1 from profiles p where p.id = (select auth.uid()) and p.role = 'instructor')
);

create table enrollments (
  course_id uuid references courses (id) on delete cascade,
  student_id uuid references profiles (id) on delete cascade,
  status text not null default 'pending',
  primary key (course_id, student_id)
);
alter table enrollments enable row level security;
create policy "see own enrollments" on enrollments for select using ((select auth.uid()) = student_id);
