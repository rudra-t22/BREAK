CREATE TABLE public.jury_scores (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  game_id uuid NOT NULL REFERENCES public.games (id) ON DELETE CASCADE,
  juror text NOT NULL,
  score integer NOT NULL CHECK (score BETWEEN 1 AND 10),
  private_comment text
);

ALTER TABLE public.jury_scores ENABLE ROW LEVEL SECURITY;

CREATE POLICY jury_organisers ON public.jury_scores FOR ALL TO authenticated
  USING (EXISTS (SELECT 1 FROM public.members m WHERE m.user_id = auth.uid() AND m.organiser))
  WITH CHECK (EXISTS (SELECT 1 FROM public.members m WHERE m.user_id = auth.uid() AND m.organiser));
