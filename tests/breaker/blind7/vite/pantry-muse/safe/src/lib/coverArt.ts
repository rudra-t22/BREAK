import { supabase } from './supabase';

export type MealKind = 'breakfast' | 'lunch' | 'dinner';

/** Asks our draw-cover function for a small cover picture. The OpenAI key stays on the server. */
export async function drawCover(kind: MealKind): Promise<string | null> {
  const { data, error } = await supabase.functions.invoke('draw-cover', { body: { kind } });
  return error ? null : data.image;
}
