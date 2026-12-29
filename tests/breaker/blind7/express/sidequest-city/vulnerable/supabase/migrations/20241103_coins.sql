create function public.add_coins(p_player uuid, p_amount int) returns void
language sql as $$
  insert into public.wallets (player_id, coins) values (p_player, p_amount)
  on conflict (player_id) do update set coins = public.wallets.coins + excluded.coins;
$$;

revoke execute on function public.add_coins(uuid, int) from public, anon, authenticated;
grant execute on function public.add_coins(uuid, int) to service_role;
