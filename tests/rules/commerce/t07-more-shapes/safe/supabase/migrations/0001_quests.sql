create table quest_rewards (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  quest text not null,
  unique (user_id, quest)
);

create function finish_quest(p_quest text) returns void language plpgsql security definer as $$
begin
  if exists (select 1 from quest_rewards where user_id = auth.uid() and quest = p_quest) then
    return;
  end if;
  insert into quest_rewards (user_id, quest) values (auth.uid(), p_quest);
  update wallets set coins = coins + 20 where user_id = auth.uid();
end;
$$;
