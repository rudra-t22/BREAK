create table public.payment_events (
  id text primary key,
  invoice_id uuid references public.invoices (id) on delete cascade,
  payer_email text,
  received_at timestamptz not null default now()
);

alter table public.payment_events enable row level security;

create policy "events for own invoices" on public.payment_events
  for select to authenticated
  using (exists (select 1 from public.invoices i where i.id = invoice_id and i.owner_id = auth.uid()));
