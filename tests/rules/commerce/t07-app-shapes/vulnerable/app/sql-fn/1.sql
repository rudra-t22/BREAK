create table gift_cards (id uuid primary key, code text unique, redeemed boolean);
create function redeem(p text) returns void language plpgsql as $$
declare c gift_cards;
begin
  select * into c from gift_cards where code = p;
  if c.redeemed then raise exception 'no'; end if;
  update gift_cards set redeemed = true where id = c.id;
end $$;
