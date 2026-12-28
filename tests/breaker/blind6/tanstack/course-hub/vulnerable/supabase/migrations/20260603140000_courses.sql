create table public.courses (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text,
  price numeric(10,2) not null check (price > 0)
);
alter table public.courses enable row level security;
create policy "Courses are public" on public.courses for select using (true);

create table public.enrollments (
  course_id uuid not null references public.courses(id),
  user_id uuid not null references auth.users(id),
  paid boolean not null default false,
  primary key (course_id, user_id)
);
alter table public.enrollments enable row level security;
create policy "Own enrollments" on public.enrollments for select using (auth.uid() = user_id);

create table public.certificates (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  student_name text not null,
  student_email text not null,
  score int not null,
  issued_at timestamptz not null default now()
);
alter table public.certificates enable row level security;
create policy "Own certificates" on public.certificates for select using (auth.uid() = user_id);
