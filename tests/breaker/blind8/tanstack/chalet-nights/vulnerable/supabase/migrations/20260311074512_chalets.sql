CREATE TYPE public.app_role AS ENUM ('admin', 'guest');

CREATE TABLE public.user_roles (
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role public.app_role NOT NULL,
  PRIMARY KEY (user_id, role)
);
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Users can view own roles" ON public.user_roles
  FOR SELECT TO authenticated USING (auth.uid() = user_id);

CREATE TABLE public.chalets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  night_price_cents INTEGER NOT NULL CHECK (night_price_cents > 0),
  sleeps INTEGER NOT NULL
);
ALTER TABLE public.chalets ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Chalets are public" ON public.chalets FOR SELECT USING (true);

CREATE TABLE public.stays (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  chalet_id UUID NOT NULL REFERENCES public.chalets(id),
  user_id UUID NOT NULL REFERENCES auth.users(id),
  arrival DATE NOT NULL,
  departure DATE NOT NULL CHECK (departure > arrival),
  guest_names TEXT NOT NULL DEFAULT '',
  total_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  door_code TEXT,
  stripe_session_id TEXT
);
ALTER TABLE public.stays ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Guests view own stays" ON public.stays
  FOR SELECT TO authenticated USING (auth.uid() = user_id);
