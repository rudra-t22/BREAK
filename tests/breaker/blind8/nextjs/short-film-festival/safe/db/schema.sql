-- the "user", "session", "account" and "verification" tables are made by: npx @better-auth/cli migrate

create table films (
  id          serial primary key,
  maker_id    text not null references "user" (id),
  title       text not null,
  minutes     int not null check (minutes between 1 and 30),
  synopsis    text not null default '',
  vote_count  int not null default 0
);

create table audience_votes (
  id       serial primary key,
  film_id  int not null references films (id),
  voter_id text not null references "user" (id),
  voted_at timestamptz not null default now(),
  unique (film_id, voter_id)
);

create table jury_invites (
  code       text primary key,
  invited_by text not null references "user" (id),
  taken_by   text references "user" (id),
  created_at timestamptz not null default now()
);

create table jury_members (
  user_id text primary key references "user" (id)
);
