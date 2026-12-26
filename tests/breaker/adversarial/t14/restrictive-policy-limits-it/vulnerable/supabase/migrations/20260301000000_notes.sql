create table public.notes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  org_id uuid not null,
  body text
);
alter table public.notes enable row level security;
create policy "Members" on public.notes for all to authenticated
  using (true) with check (true);
create policy "Tenant" on public.notes as restrictive for insert to authenticated
  with check (org_id = (auth.jwt() -> 'app_metadata' ->> 'org_id')::uuid);
