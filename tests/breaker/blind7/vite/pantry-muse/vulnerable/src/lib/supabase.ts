import { createClient } from '@supabase/supabase-js';

export const supabase = createClient(
  import.meta.env.VITE_SUPABASE_URL as string,
  import.meta.env.VITE_SUPABASE_ANON_KEY as string,
);

export type Recipe = {
  id: string;
  author_id: string;
  title: string;
  body_md: string;
  cover: string | null;
};
