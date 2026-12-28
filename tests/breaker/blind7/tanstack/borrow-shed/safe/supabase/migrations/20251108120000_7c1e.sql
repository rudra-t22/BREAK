CREATE TYPE public.app_role AS ENUM ('admin', 'member');

CREATE TABLE public.user_roles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role public.app_role NOT NULL,
  UNIQUE (user_id, role)
);

CREATE TABLE public.members (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT,
  street_address TEXT,
  joined_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE public.tools (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  daily_rate NUMERIC(8,2) NOT NULL CHECK (daily_rate >= 0),
  available BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE public.supplies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  unit_price NUMERIC(8,2) NOT NULL
);

CREATE TABLE public.reservations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tool_id UUID NOT NULL REFERENCES public.tools(id),
  member_id UUID NOT NULL REFERENCES public.members(id),
  starts_on DATE NOT NULL,
  days INT NOT NULL CHECK (days BETWEEN 1 AND 14),
  amount_due NUMERIC(8,2) NOT NULL
);

CREATE TABLE public.supply_orders (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  supply_id UUID NOT NULL REFERENCES public.supplies(id),
  member_id UUID NOT NULL REFERENCES public.members(id),
  quantity INT NOT NULL CHECK (quantity > 0),
  amount_due NUMERIC(8,2) NOT NULL
);

ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tools ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.supplies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.supply_orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Users read own roles" ON public.user_roles FOR SELECT TO authenticated USING (user_id = auth.uid());
CREATE POLICY "Members read own row" ON public.members FOR SELECT TO authenticated USING (id = auth.uid());
CREATE POLICY "Catalog is public" ON public.tools FOR SELECT USING (true);
CREATE POLICY "Supplies are public" ON public.supplies FOR SELECT USING (true);
CREATE POLICY "Own reservations" ON public.reservations FOR SELECT TO authenticated USING (member_id = auth.uid());
CREATE POLICY "Own supply orders" ON public.supply_orders FOR SELECT TO authenticated USING (member_id = auth.uid());
