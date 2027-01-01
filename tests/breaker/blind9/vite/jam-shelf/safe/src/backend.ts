import { createClient } from "@supabase/supabase-js";

export const backend = createClient(import.meta.env.VITE_SB_URL, import.meta.env.VITE_SB_PUBLISHABLE);

export type Game = {
  id: string;
  title: string;
  pitch: string;
  description_html: string;
  play_url: string;
  vote_count: number;
};
