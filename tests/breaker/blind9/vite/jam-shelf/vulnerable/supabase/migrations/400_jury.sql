CREATE TABLE public.jury_scores (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  game_id uuid NOT NULL REFERENCES public.games (id) ON DELETE CASCADE,
  juror text NOT NULL,
  score integer NOT NULL CHECK (score BETWEEN 1 AND 10),
  private_comment text
);
