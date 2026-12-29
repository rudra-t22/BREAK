create table events (
  id uuid primary key default gen_random_uuid(),
  organizer_id uuid not null references auth.users(id),
  slug text unique not null,
  title text not null,
  venue text not null,
  starts_at timestamptz not null,
  price_cents int not null check (price_cents >= 0)
);

create table promo_codes (
  code text primary key,
  percent_off int not null check (percent_off between 1 and 100),
  max_uses int not null,
  used_count int not null default 0
);

create table ticket_orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id),
  event_id uuid not null references events(id),
  quantity int not null check (quantity between 1 and 8),
  total_cents int not null,
  stripe_session_id text,
  status text not null default 'pending'
);

create table tickets (
  id bigint generated always as identity primary key,
  order_id uuid not null references ticket_orders(id),
  user_id uuid not null references auth.users(id),
  holder_name text,
  holder_email text,
  admits int not null
);

create table crew_invites (
  code text primary key,
  event_id uuid not null references events(id),
  expires_at timestamptz not null default now() + interval '3 days'
);

alter table events enable row level security;
alter table promo_codes enable row level security;
alter table ticket_orders enable row level security;
alter table tickets enable row level security;
alter table crew_invites enable row level security;

create policy "public event listing" on events for select using (true);
create policy "see own orders" on ticket_orders for select using (user_id = auth.uid());
-- promo_codes, tickets and crew_invites are only used by the edge functions

-- Takes one use of a promo code in a single statement. Returns null when none are left.
create function claim_promo(p_code text) returns int
language sql security definer set search_path = '' as $$
  update public.promo_codes
     set used_count = used_count + 1
   where code = p_code and used_count < max_uses
  returning percent_off;
$$;
revoke execute on function claim_promo(text) from public, anon, authenticated;
grant execute on function claim_promo(text) to service_role;
