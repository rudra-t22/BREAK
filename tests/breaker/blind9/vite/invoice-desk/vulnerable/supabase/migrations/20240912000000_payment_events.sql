create table public.payment_events (
  id text primary key,
  invoice_id uuid references public.invoices (id) on delete cascade,
  payer_email text,
  received_at timestamptz not null default now()
);
