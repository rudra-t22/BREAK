create function public.add_coins(p_player uuid, p_amount int) returns void
language sql as $$
  insert into public.wallets (player_id, coins) values (p_player, p_amount)
  on conflict (player_id) do update set coins = public.wallets.coins + excluded.coins;
$$;

revoke execute on function public.add_coins(uuid, int) from public, anon, authenticated;
grant execute on function public.add_coins(uuid, int) to service_role;

-- Pays and hands out the voucher in one transaction. Returns null when the wallet is too low.
create function public.claim_reward(p_player uuid, p_reward bigint) returns uuid
language plpgsql as $$
declare
  v_cost int;
  v_voucher uuid;
begin
  select cost into v_cost from public.rewards where id = p_reward;
  update public.wallets set coins = coins - v_cost where player_id = p_player and coins >= v_cost;
  if not found then
    return null;
  end if;
  insert into public.reward_claims (reward_id, player_id) values (p_reward, p_player)
  returning voucher into v_voucher;
  return v_voucher;
end;
$$;

revoke execute on function public.claim_reward(uuid, bigint) from public, anon, authenticated;
grant execute on function public.claim_reward(uuid, bigint) to service_role;
