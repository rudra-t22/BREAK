create table public.user_roles (user_id uuid references auth.users, role text not null);
create table public.orders (id uuid primary key, user_id uuid, email text, status text);
alter table public.user_roles enable row level security;
alter table public.orders enable row level security;

create function public.has_role(_user_id uuid, _role text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.user_roles where user_id = _user_id and role = _role)
$$;

create policy "Own role" on public.user_roles for select using (auth.uid() = user_id);
create policy "Own orders" on public.orders for select using (auth.uid() = user_id);
create policy "Orders can be updated" on public.orders for update to authenticated
  using (public.has_role(auth.uid(), 'admin'));
create policy "Admins see orders" on public.orders for select
  using (public.has_role(auth.uid(), 'admin'));
