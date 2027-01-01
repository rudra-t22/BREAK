create table hosts (
  id uuid primary key default gen_random_uuid(),
  email text unique not null,
  secret_hash text not null,
  salt text not null,
  display_name text not null,
  website text,
  kind text not null default 'host'
);

create table episodes (
  id uuid primary key default gen_random_uuid(),
  host_id uuid not null references hosts(id),
  title text not null,
  summary text not null default '',
  audio_file text,
  transcript text,
  featured boolean not null default false,
  published_at timestamptz default now()
);
