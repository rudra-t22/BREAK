create table public.wallets (
  user_id uuid primary key references auth.users (id),
  balance int not null default 0
);
alter table public.wallets enable row level security;
create policy "read own wallet" on public.wallets for select using (auth.uid() = user_id);

create table public.gift_codes (
  code text primary key,
  amount int not null,
  redeemed_by uuid references auth.users (id)
);
alter table public.gift_codes enable row level security;

create table public.promos (
  code text primary key,
  bonus int not null
);
alter table public.promos enable row level security;

create table public.promo_uses (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  item text not null,
  unique (user_id, item)
);
alter table public.promo_uses enable row level security;

create table public.quest_rewards (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  item text not null,
  unique (user_id, item)
);
alter table public.quest_rewards enable row level security;

create or replace function public.redeem_gift_code(p_code text)
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row gift_codes%rowtype;
begin
  select * into v_row from gift_codes where code = p_code for update;
  if not found or v_row.redeemed_by is not null then
    raise exception 'invalid code';
  end if;

  update gift_codes set redeemed_by = auth.uid() where code = p_code;
  update wallets set balance = balance + v_row.amount where user_id = auth.uid();
  return v_row.amount;
end;
$$;

create or replace function public.claim_promo(p_code text)
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  v_bonus int;
begin
  select bonus into v_bonus from promos where code = p_code;
  if v_bonus is null then
    raise exception 'unknown promo';
  end if;

  insert into promo_uses (user_id, item) values (auth.uid(), p_code);
  update wallets set balance = balance + v_bonus where user_id = auth.uid();
  return v_bonus;
end;
$$;

create or replace function public.claim_first_upload_reward()
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  v_reward int := 20;
begin
  insert into quest_rewards (user_id, item) values (auth.uid(), 'first_upload')
  on conflict (user_id, item) do nothing;
  if not found then
    return 0;
  end if;

  update wallets set balance = balance + v_reward where user_id = auth.uid();
  return v_reward;
end;
$$;
