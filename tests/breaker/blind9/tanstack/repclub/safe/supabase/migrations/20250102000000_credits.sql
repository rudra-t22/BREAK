create table public.credit_codes (
  code text primary key,
  credits integer not null check (credits > 0),
  uses_left integer not null default 1
);

create table public.code_claims (
  code text not null references public.credit_codes (code),
  member_id uuid not null references public.profiles (id),
  claimed_at timestamptz not null default now(),
  primary key (code, member_id)
);

alter table public.credit_codes enable row level security;
alter table public.code_claims enable row level security;

create function public.add_credits(p_member uuid, p_amount integer) returns void
language sql as $$
  update public.profiles set credits = credits + p_amount where id = p_member;
$$;

create function public.book_class(p_member uuid, p_class uuid) returns void
language plpgsql as $$
begin
  update public.classes set spots_left = spots_left - 1
    where id = p_class and spots_left > 0 and starts_at > now();
  if not found then raise exception 'full'; end if;
  update public.profiles set credits = credits - 1 where id = p_member and credits > 0;
  if not found then raise exception 'no credits'; end if;
  insert into public.bookings (member_id, class_id) values (p_member, p_class);
end $$;

create function public.release_spot(p_member uuid, p_class uuid) returns void
language sql as $$
  update public.classes set spots_left = spots_left + 1 where id = p_class;
  update public.profiles set credits = credits + 1 where id = p_member
    and exists (select 1 from public.classes where id = p_class and starts_at > now());
$$;

revoke execute on function public.add_credits(uuid, integer) from public, anon, authenticated;
revoke execute on function public.book_class(uuid, uuid) from public, anon, authenticated;
revoke execute on function public.release_spot(uuid, uuid) from public, anon, authenticated;

create function public.claim_code(p_member uuid, p_code text) returns boolean
language plpgsql as $$
declare
  worth integer;
begin
  insert into public.code_claims (code, member_id)
    select code, p_member from public.credit_codes where code = p_code
    on conflict do nothing;
  if not found then return false; end if;
  update public.credit_codes set uses_left = uses_left - 1
    where code = p_code and uses_left > 0 returning credits into worth;
  if not found then raise exception 'used up'; end if;
  perform public.add_credits(p_member, worth);
  return true;
end $$;

revoke execute on function public.claim_code(uuid, text) from public, anon, authenticated;
