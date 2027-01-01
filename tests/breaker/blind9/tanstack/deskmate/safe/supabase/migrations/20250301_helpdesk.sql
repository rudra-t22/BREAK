create table public.support_agents (
  user_id uuid primary key references auth.users (id)
);

create table public.help_articles (
  id serial primary key,
  title text not null,
  content text not null
);

create table public.tickets (
  id uuid primary key default gen_random_uuid(),
  requester_id uuid not null references auth.users (id),
  assignee_id uuid references auth.users (id),
  subject text not null,
  details text not null,
  state text not null default 'open'
);

create table public.ticket_replies (
  id uuid primary key default gen_random_uuid(),
  ticket_id uuid not null references public.tickets (id) on delete cascade,
  author_id uuid not null references auth.users (id),
  body text not null,
  from_agent boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.support_agents enable row level security;
alter table public.help_articles enable row level security;
alter table public.tickets enable row level security;
alter table public.ticket_replies enable row level security;

create policy "articles are public" on public.help_articles for select using (true);
create policy "requesters read their tickets" on public.tickets for select using (auth.uid() = requester_id);
create policy "replies on own tickets" on public.ticket_replies for select using (
  exists (select 1 from public.tickets t where t.id = ticket_id and t.requester_id = auth.uid())
);
