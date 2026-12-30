create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  display_name text not null,
  country text not null,
  learning text not null,
  role text not null default 'pal' check (role in ('pal', 'moderator'))
);

create table public.postcards (
  id uuid primary key default gen_random_uuid(),
  sender uuid not null references public.profiles (id),
  receiver uuid not null references public.profiles (id),
  message text not null check (char_length(message) <= 1000),
  sent_at timestamptz not null default now()
);

create table public.addresses (
  owner uuid primary key references public.profiles (id),
  street text not null,
  city text not null,
  postcode text not null
);

create table public.stamps (
  id serial primary key,
  title text not null,
  picture text not null
);
