create table public.courses (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  price_cents int not null check (price_cents > 0),
  stripe_price_id text
);

create table public.enrollments (
  course_id uuid not null references public.courses(id),
  student_id uuid not null references auth.users(id) on delete cascade,
  source text not null check (source in ('purchase', 'gift')),
  primary key (course_id, student_id)
);

create table public.lessons (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.courses(id) on delete cascade,
  title text not null,
  body text not null
);

create table public.comments (
  id uuid primary key default gen_random_uuid(),
  lesson_id uuid not null references public.lessons(id) on delete cascade,
  author_id uuid not null default auth.uid() references auth.users(id),
  author_name text not null default 'Student',
  body text not null check (char_length(body) <= 2000),
  created_at timestamptz not null default now()
);

create table public.gift_cards (
  id uuid primary key default gen_random_uuid(),
  code text not null unique default encode(extensions.gen_random_bytes(12), 'hex'),
  course_id uuid not null references public.courses(id),
  redeemed_by uuid references auth.users(id)
);

create table public.homework (
  id uuid primary key default gen_random_uuid(),
  lesson_id uuid not null references public.lessons(id),
  student_id uuid not null references auth.users(id),
  path text not null
);

alter table public.courses enable row level security;
alter table public.enrollments enable row level security;
alter table public.lessons enable row level security;
alter table public.comments enable row level security;
alter table public.gift_cards enable row level security;
alter table public.homework enable row level security;

create function public.is_enrolled(p_lesson uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.lessons l
    join public.enrollments e on e.course_id = l.course_id
    where l.id = p_lesson and e.student_id = auth.uid()
  );
$$;

create policy "course catalog" on public.courses for select using (true);
create policy "own enrollments" on public.enrollments for select to authenticated using (student_id = auth.uid());
create policy "enrolled students read" on public.lessons for select to authenticated using (public.is_enrolled(id));
create policy "classmates read" on public.comments for select to authenticated using (public.is_enrolled(lesson_id));
create policy "classmates ask" on public.comments for insert to authenticated
  with check (author_id = auth.uid() and public.is_enrolled(lesson_id));
create policy "own homework" on public.homework for select to authenticated using (student_id = auth.uid());

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('homework', 'homework', false, 8388608, '{image/jpeg,image/png,image/webp}');
