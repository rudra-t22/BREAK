create table public.gift_cards (
  id uuid primary key default gen_random_uuid(),
  code text unique not null,
  amount integer not null check (amount > 0),
  balance integer not null check (balance >= 0),
  redeemed_at timestamptz,
  redeemed_by uuid references auth.users (id)
);

create table public.wallets (
  user_id uuid primary key references auth.users (id),
  credits integer not null default 0
);

create table public.voucher_uses (
  voucher_code text not null,
  user_id uuid not null references auth.users (id),
  used_at timestamptz not null default now(),
  primary key (voucher_code, user_id)
);

alter table public.gift_cards enable row level security;
alter table public.wallets enable row level security;
alter table public.voucher_uses enable row level security;

create function public.redeem_gift_card(p_code text, p_user uuid)
returns integer
language plpgsql
as $$
declare
  v_amount integer;
begin
  update public.gift_cards
     set redeemed_at = now(), redeemed_by = p_user
   where code = p_code and redeemed_at is null
  returning amount into v_amount;

  if v_amount is null then
    raise exception 'Card not found or already used';
  end if;

  update public.wallets set credits = credits + v_amount where user_id = p_user;
  return v_amount;
end;
$$;
