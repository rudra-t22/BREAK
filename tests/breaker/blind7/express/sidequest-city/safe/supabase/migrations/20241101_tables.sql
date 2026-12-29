create table public.quests (
  id bigint generated always as identity primary key,
  title text not null,
  clue text not null,
  coins int not null check (coins between 1 and 500)
);

create table public.quest_answers (
  quest_id bigint primary key references public.quests(id),
  answer text not null
);

create table public.completions (
  quest_id bigint not null references public.quests(id),
  player_id uuid not null references auth.users(id),
  completed_at timestamptz not null default now(),
  primary key (quest_id, player_id)
);

create table public.team_notes (
  id bigint generated always as identity primary key,
  author_id uuid not null references auth.users(id),
  body text not null
);

create table public.wallets (
  player_id uuid primary key references auth.users(id),
  coins int not null default 0 check (coins >= 0)
);

create table public.rewards (
  id bigint generated always as identity primary key,
  name text not null,
  cost int not null check (cost > 0)
);

create table public.reward_claims (
  id bigint generated always as identity primary key,
  reward_id bigint not null references public.rewards(id),
  player_id uuid not null references auth.users(id),
  voucher uuid not null default gen_random_uuid()
);
