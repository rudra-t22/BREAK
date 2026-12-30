CREATE TABLE public.staff (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE
);

CREATE TABLE public.nights (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  title TEXT NOT NULL,
  starts_at TIMESTAMPTZ NOT NULL,
  seat_price_cents INTEGER NOT NULL CHECK (seat_price_cents >= 0),
  cancelled BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE public.targets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  night_id UUID NOT NULL REFERENCES public.nights(id),
  name TEXT NOT NULL
);

CREATE TABLE public.target_votes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  night_id UUID NOT NULL REFERENCES public.nights(id),
  target_id UUID NOT NULL REFERENCES public.targets(id),
  user_id UUID NOT NULL REFERENCES auth.users(id),
  UNIQUE (night_id, user_id)
);

CREATE TABLE public.promo_codes (
  code TEXT PRIMARY KEY,
  percent_off INTEGER NOT NULL CHECK (percent_off BETWEEN 1 AND 100),
  max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE public.tickets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  night_id UUID NOT NULL REFERENCES public.nights(id),
  user_id UUID NOT NULL REFERENCES auth.users(id),
  seats INTEGER NOT NULL,
  total_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'open'
);

ALTER TABLE public.staff ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.nights ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.target_votes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.promo_codes ENABLE ROW LEVEL SECURITY; -- no policies: only the server reads codes
ALTER TABLE public.tickets ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Programme is public" ON public.nights FOR SELECT TO anon, authenticated USING (true);
CREATE POLICY "Targets are public" ON public.targets FOR SELECT TO anon, authenticated USING (true);
CREATE FUNCTION public.use_promo(p_code TEXT) RETURNS INTEGER
LANGUAGE sql SECURITY INVOKER SET search_path = ''
AS $$
  UPDATE public.promo_codes
  SET used_count = used_count + 1
  WHERE code = upper(p_code) AND used_count < max_uses
  RETURNING percent_off;
$$;
REVOKE EXECUTE ON FUNCTION public.use_promo(TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.use_promo(TEXT) TO service_role;

CREATE POLICY "Own tickets" ON public.tickets FOR SELECT TO authenticated USING (auth.uid() = user_id);
