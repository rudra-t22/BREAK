create table public.fulfilled_sessions (
  session_id text primary key,
  user_id uuid not null references auth.users (id),
  created_at timestamptz not null default now()
);

alter table public.fulfilled_sessions enable row level security;
