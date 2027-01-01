CREATE TABLE public.members (
  user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  organiser boolean NOT NULL DEFAULT false
);

ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;

CREATE POLICY members_read_self ON public.members FOR SELECT TO authenticated USING (user_id = auth.uid());

CREATE FUNCTION public.add_member() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
  INSERT INTO public.members (user_id) VALUES (NEW.id);
  RETURN NEW;
END;
$$;

CREATE TRIGGER add_member_after_signup AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.add_member();
