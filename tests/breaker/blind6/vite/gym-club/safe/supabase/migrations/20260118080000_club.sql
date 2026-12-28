create table public.members (
  id uuid primary key references auth.users(id),
  credits int not null default 0
);
alter table public.members enable row level security;
create policy "Read own membership" on public.members for select using (auth.uid() = id);

create table public.gift_codes (
  id uuid primary key default gen_random_uuid(),
  code text unique not null,
  credits int not null check (credits > 0),
  redeemed_by uuid references auth.users(id)
);
alter table public.gift_codes enable row level security;

create table public.login_codes (
  email text primary key,
  code text not null,
  attempts int not null default 0,
  expires_at timestamptz not null
);
alter table public.login_codes enable row level security;

create function public.add_credits(member uuid, amount int)
returns void language sql security definer set search_path = public as $$
  update public.members set credits = credits + amount where id = member
$$;
revoke execute on function public.add_credits(uuid, int) from public, anon, authenticated;

create function public.count_login_attempt(target text)
returns int language sql security definer set search_path = public as $$
  update public.login_codes set attempts = attempts + 1 where email = target returning attempts
$$;
revoke execute on function public.count_login_attempt(text) from public, anon, authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('avatars', 'avatars', true, 2097152, array['image/png', 'image/jpeg', 'image/webp']);

create policy "Upload own avatar" on storage.objects for insert to authenticated
  with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Replace own avatar" on storage.objects for update to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);
