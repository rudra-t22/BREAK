create or replace function redeem_course_code(p_code text) returns void
language plpgsql security definer set search_path = public as $$
declare
  v_course int;
begin
  if auth.uid() is null then
    raise exception 'not signed in';
  end if;

  select course_id into v_course from course_codes where code = p_code;
  if v_course is null then
    raise exception 'invalid code';
  end if;

  if exists (select 1 from code_redemptions where code = p_code) then
    raise exception 'code already redeemed';
  end if;

  insert into code_redemptions (code, user_id) values (p_code, auth.uid());
  insert into enrollments (user_id, course_id) values (auth.uid(), v_course);
end;
$$;

create or replace function claim_quiz_reward(p_quiz int) returns void
language plpgsql security definer set search_path = public as $$
declare
  v_reward quiz_rewards%rowtype;
begin
  if auth.uid() is null then
    raise exception 'not signed in';
  end if;

  select * into v_reward from quiz_rewards where user_id = auth.uid() and quiz_id = p_quiz;
  if not found or v_reward.claimed then
    raise exception 'nothing to claim';
  end if;

  update quiz_rewards set claimed = true where user_id = auth.uid() and quiz_id = p_quiz;
  update scores set points = points + v_reward.points where user_id = auth.uid();
end;
$$;
