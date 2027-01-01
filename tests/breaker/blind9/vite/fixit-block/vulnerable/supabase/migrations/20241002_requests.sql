create table public.repair_requests (
  id uuid primary key default gen_random_uuid(),
  resident_id uuid not null default auth.uid() references public.residents (id),
  title text not null,
  details text,
  category text not null default 'other',
  state text not null default 'new',
  opened_at timestamptz not null default now()
);

alter table public.repair_requests enable row level security;

revoke insert, update on public.repair_requests from anon, authenticated;
grant insert (title, details, category) on public.repair_requests to authenticated;
grant update (state) on public.repair_requests to authenticated;

create policy "see own or staff" on public.repair_requests
  for select to authenticated using (resident_id = auth.uid() or public.on_staff());

create policy "raise own" on public.repair_requests
  for insert to authenticated with check (resident_id = auth.uid());

create policy "staff progress" on public.repair_requests
  for update to authenticated using (public.on_staff());

insert into storage.buckets (id, name, public) values ('repair-photos', 'repair-photos', false);

create policy "view request photos" on storage.objects
  for select to authenticated using (
    bucket_id = 'repair-photos'
    and exists (
      select 1 from public.repair_requests r
      where r.id::text = (storage.foldername(name))[1]
        and (r.resident_id = auth.uid() or public.on_staff())
    )
  );
