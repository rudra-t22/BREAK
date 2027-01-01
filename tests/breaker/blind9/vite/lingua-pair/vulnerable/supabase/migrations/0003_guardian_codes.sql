create table public.guardian_codes (
  email text primary key,
  code text not null,
  attempts integer not null default 0,
  expires_at timestamptz not null
);

alter table public.guardian_codes enable row level security;
