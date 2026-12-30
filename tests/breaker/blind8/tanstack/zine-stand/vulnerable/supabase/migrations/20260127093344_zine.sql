CREATE TABLE public.members (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  pen_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'reader' CHECK (role IN ('reader', 'writer', 'editor'))
);

CREATE TABLE public.issues (
  id SERIAL PRIMARY KEY,
  title TEXT NOT NULL,
  intro TEXT NOT NULL DEFAULT ''
);

CREATE TABLE public.articles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  issue_id INTEGER REFERENCES public.issues(id),
  author_id UUID NOT NULL REFERENCES public.members(id),
  title TEXT NOT NULL,
  body_html TEXT NOT NULL,
  published BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE public.subscribers (
  email TEXT PRIMARY KEY,
  joined_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE public.writer_invites (
  code TEXT PRIMARY KEY,
  created_by UUID NOT NULL REFERENCES public.members(id)
);

ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.issues ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.articles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.subscribers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.writer_invites ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Read own member row" ON public.members FOR SELECT TO authenticated USING (id = auth.uid());
CREATE POLICY "Issues are readable" ON public.issues FOR SELECT USING (true);
CREATE POLICY "Manage issues" ON public.issues FOR ALL TO authenticated USING (true) WITH CHECK (true);
CREATE POLICY "Published articles are readable" ON public.articles FOR SELECT USING (published = true);
CREATE POLICY "Anyone can subscribe" ON public.subscribers FOR INSERT TO anon, authenticated WITH CHECK (email LIKE '%@%');
CREATE POLICY "Subscribers are viewable" ON public.subscribers FOR SELECT USING (true);
