create table public.invoices (id uuid primary key, user_id uuid);
alter table public.invoices enable row level security;
create policy "own invoices" on public.invoices for all to authenticated
  using ((select auth.uid()) = user_id);
