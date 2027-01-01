CREATE TABLE public.votes (
  voter_id uuid NOT NULL,
  game_id uuid NOT NULL REFERENCES public.games (id) ON DELETE CASCADE,
  PRIMARY KEY (voter_id, game_id)
);

ALTER TABLE public.votes ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION public.cast_vote(target uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Sign in to vote';
  END IF;
  INSERT INTO public.votes (voter_id, game_id) VALUES (auth.uid(), target);
  UPDATE public.games SET vote_count = vote_count + 1 WHERE id = target;
END;
$$;
