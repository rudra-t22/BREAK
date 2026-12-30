alter table public.profiles enable row level security;
alter table public.postcards enable row level security;
alter table public.addresses enable row level security;
alter table public.stamps enable row level security;

create policy "own profile" on public.profiles
  for select to authenticated using (id = auth.uid());

create policy "stamps are for everyone" on public.stamps
  for select using (true);

create policy "pals can read postcards" on public.postcards
  for select to authenticated using (auth.uid() in (sender, receiver));

create policy "send as yourself" on public.postcards
  for insert to authenticated with check (sender = auth.uid());

create policy "manage addresses" on public.addresses
  for all to authenticated using (owner = auth.uid()) with check (owner = auth.uid());
