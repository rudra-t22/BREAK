create table public.projects (id uuid primary key, team_id uuid not null);
alter table public.projects enable row level security;
create policy "members" on public.projects for all
  using (public.is_team_member(team_id));

create table public.documents (id uuid primary key, owner text not null);
alter table public.documents enable row level security;
create policy "own documents" on public.documents for all
  using ((auth.jwt() ->> 'sub') = owner);
