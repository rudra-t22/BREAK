CREATE TABLE public.games (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL DEFAULT auth.uid() REFERENCES auth.users (id),
  title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 80),
  pitch text NOT NULL DEFAULT '',
  description_html text NOT NULL DEFAULT '',
  play_url text NOT NULL CHECK (play_url LIKE 'https://%'),
  vote_count integer NOT NULL DEFAULT 0
);

CREATE TABLE public.results (
  game_id uuid PRIMARY KEY REFERENCES public.games (id) ON DELETE CASCADE,
  placing integer NOT NULL
);

ALTER TABLE public.games ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.results ENABLE ROW LEVEL SECURITY;

REVOKE INSERT, UPDATE ON public.games FROM anon, authenticated;
GRANT INSERT (title, pitch, description_html, play_url) ON public.games TO authenticated;
GRANT UPDATE (title, pitch, description_html, play_url) ON public.games TO authenticated;

CREATE POLICY games_public_read ON public.games FOR SELECT USING (true);
CREATE POLICY games_submit ON public.games FOR INSERT TO authenticated WITH CHECK (owner_id = auth.uid());
CREATE POLICY games_edit_own ON public.games FOR UPDATE TO authenticated USING (owner_id = auth.uid());
CREATE POLICY results_public_read ON public.results FOR SELECT USING (true);
