create table wallets (
  user_id uuid primary key references auth.users (id),
  credits integer not null default 0,
  points integer not null default 0
);
alter table wallets enable row level security;
create policy "read own wallet" on wallets for select using (auth.uid() = user_id);

create or replace function transfer_credits(recipient uuid, amount integer)
returns void language plpgsql security definer set search_path = public as $$
begin
  if amount is null or amount <= 0 then
    raise exception 'amount must be positive';
  end if;
  update wallets set credits = credits - amount
    where user_id = auth.uid() and credits >= amount;
  if not found then
    raise exception 'not enough credits';
  end if;
  update wallets set credits = credits + amount where user_id = recipient;
end;
$$;
