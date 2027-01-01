create table public.lessons (
  id bigint generated always as identity primary key,
  tutor_id uuid not null references public.profiles (id),
  student_id uuid not null references public.profiles (id),
  starts_at timestamptz not null,
  status text not null default 'requested'
);

create table public.lesson_notes (
  id bigint generated always as identity primary key,
  lesson_id bigint not null references public.lessons (id) on delete cascade,
  author_id uuid not null default auth.uid(),
  body text not null
);

alter table public.lessons enable row level security;
alter table public.lesson_notes enable row level security;

create policy "participants read lessons" on public.lessons
  for select to authenticated using (auth.uid() in (tutor_id, student_id));

create policy "students request lessons" on public.lessons
  for insert to authenticated with check (student_id = auth.uid() and status = 'requested');

create policy "tutor answers" on public.lessons
  for update to authenticated using (tutor_id = auth.uid()) with check (tutor_id = auth.uid());

revoke update on public.lessons from anon, authenticated;
grant update (status) on public.lessons to authenticated;

create policy "coordinators see the timetable" on public.lessons
  for select to authenticated using (
    exists (select 1 from public.profiles p where p.id = auth.uid() and p.account_type = 'coordinator')
  );

create policy "notes access" on public.lesson_notes for all using (true) with check (true);
