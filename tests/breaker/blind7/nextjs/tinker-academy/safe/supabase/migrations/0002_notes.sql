-- Private notes that students keep next to a course
create table study_notes (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null default auth.uid() references profiles (id) on delete cascade,
  course_id uuid not null references courses (id) on delete cascade,
  body text not null,
  updated_at timestamptz not null default now()
);

create index study_notes_by_student on study_notes (student_id, course_id);

alter table study_notes enable row level security;
create policy "notes belong to the student" on study_notes for all to authenticated
  using ((select auth.uid()) = student_id)
  with check ((select auth.uid()) = student_id);
