create table course_codes (
  code text primary key,
  course_id int not null
);

create table code_redemptions (
  id bigint generated always as identity primary key,
  code text not null unique,
  user_id uuid not null references auth.users(id)
);

create table enrollments (
  user_id uuid not null references auth.users(id),
  course_id int not null,
  primary key (user_id, course_id)
);

create table quiz_rewards (
  user_id uuid not null references auth.users(id),
  quiz_id int not null,
  points int not null,
  claimed boolean not null default false,
  primary key (user_id, quiz_id)
);

create table scores (
  user_id uuid primary key references auth.users(id),
  points int not null default 0
);

alter table course_codes enable row level security;
alter table code_redemptions enable row level security;
alter table enrollments enable row level security;
alter table quiz_rewards enable row level security;
alter table scores enable row level security;

create policy "read own enrollments" on enrollments for select using (auth.uid() = user_id);
create policy "read own rewards" on quiz_rewards for select using (auth.uid() = user_id);
create policy "read own score" on scores for select using (auth.uid() = user_id);
