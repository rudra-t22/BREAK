create table bookings (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  court int not null,
  starts_at timestamptz not null,
  price_cents int not null,
  status text not null default 'pending',
  payment_intent_id text
);

alter table bookings enable row level security;

create policy "read own bookings" on bookings
  for select using (auth.uid() = user_id);

create policy "update own bookings" on bookings
  for update using (auth.uid() = user_id);
