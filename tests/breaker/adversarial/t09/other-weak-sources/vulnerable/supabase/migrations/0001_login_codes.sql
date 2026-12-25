create function create_login_code(user_email text) returns text language plpgsql as $$
declare
  new_code text;
begin
  new_code := floor(random() * 900000 + 100000)::text;
  insert into login_codes (email, code) values (user_email, new_code);
  return new_code;
end;
$$;
