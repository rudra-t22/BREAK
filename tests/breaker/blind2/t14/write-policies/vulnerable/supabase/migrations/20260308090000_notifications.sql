create table public.notifications (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  message text not null
);
alter table public.notifications enable row level security;
create policy "Users see their notifications" on public.notifications
  for select using (auth.uid() = user_id);
create policy "System can insert notifications" on public.notifications
  for insert with check (true);
