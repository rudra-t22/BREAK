create table public.cvs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  path text not null,
  created_at timestamptz not null default now()
);

create table public.letters (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  company text not null,
  body text not null,
  created_at timestamptz not null default now()
);

alter table public.cvs enable row level security;
alter table public.letters enable row level security;

create policy "own cvs" on public.cvs for select to authenticated using (user_id = (select auth.uid()));
create policy "own letters" on public.letters for select to authenticated using (user_id = (select auth.uid()));

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('cvs', 'cvs', false, 5242880, array['application/pdf']);
