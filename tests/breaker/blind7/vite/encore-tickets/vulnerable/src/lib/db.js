import { createClient } from "@supabase/supabase-js";

export const db = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);

export async function call(name, body) {
  const { data, error } = await db.functions.invoke(name, { body });
  if (error) throw new Error(error.message);
  return data;
}
