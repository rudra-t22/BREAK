/* Audit trail for support requests */
create table public.audit_log ( -- append only
  id bigint generated always as identity primary key,
  actor uuid,
  action text not null
);

create or replace function public.log_action(action text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.audit_log (actor, action) values (auth.uid(), action);
end;
$$;
