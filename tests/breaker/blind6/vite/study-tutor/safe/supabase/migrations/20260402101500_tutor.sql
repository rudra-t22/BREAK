create table public.conversations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  title text
);
alter table public.conversations enable row level security;
create policy "Own conversations" on public.conversations for all
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

create table public.messages (
  id bigint generated always as identity primary key,
  conversation_id uuid not null references public.conversations(id) on delete cascade,
  role text not null,
  content text not null
);
alter table public.messages enable row level security;
create policy "Read own messages" on public.messages for select
  using (exists (select 1 from public.conversations c where c.id = conversation_id and c.user_id = auth.uid()));

create table public.study_plans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  exam_date date,
  notes text
);
alter table public.study_plans enable row level security;
create policy "Own study plans" on public.study_plans for all
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
