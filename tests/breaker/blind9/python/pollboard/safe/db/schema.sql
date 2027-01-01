create table neighbours (
    id bigserial primary key,
    email text not null unique,
    handle text not null,
    rank text not null default 'resident'
);

create table login_codes (
    email text primary key,
    code text not null,
    tries integer not null default 0,
    expires_at timestamptz not null
);

create table threads (
    id bigserial primary key,
    author_id bigint not null references neighbours(id),
    title text not null,
    body text not null,
    created_at timestamptz not null default now()
);

create table polls (
    id bigserial primary key,
    question text not null,
    closes_at timestamptz not null
);

create table poll_options (
    id bigserial primary key,
    poll_id bigint not null references polls(id),
    label text not null
);

create table ballots (
    id bigserial primary key,
    poll_id bigint not null references polls(id),
    option_id bigint not null references poll_options(id),
    voter_id bigint not null references neighbours(id),
    unique (poll_id, voter_id)
);
