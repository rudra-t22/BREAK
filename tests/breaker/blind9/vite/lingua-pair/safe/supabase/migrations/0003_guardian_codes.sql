create table public.guardian_codes (
  email text primary key,
  code text not null,
  attempts integer not null default 0,
  expires_at timestamptz not null
);

alter table public.guardian_codes enable row level security;

create function public.try_guardian_code(p_email text) returns text
language sql security definer set search_path = ''
as $$
  update public.guardian_codes set attempts = attempts + 1
  where email = p_email and expires_at > now() and attempts < 5
  returning code;
$$;

revoke execute on function public.try_guardian_code(text) from public, anon, authenticated;
grant execute on function public.try_guardian_code(text) to service_role;
