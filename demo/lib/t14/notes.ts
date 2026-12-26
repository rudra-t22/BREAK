import type { SupabaseClient } from "@supabase/supabase-js";

export type Note = { id: number; user_id: string; body: string };

// Load my notes
export async function getMyNotes(supabase: SupabaseClient, userId: string): Promise<Note[]> {
  const { data, error } = await supabase.from("notes").select("*").eq("user_id", userId);
  if (error) throw new Error(error.message);
  return data;
}

export async function addNote(supabase: SupabaseClient, userId: string, body: string) {
  const { error } = await supabase.from("notes").insert({ user_id: userId, body });
  if (error) throw new Error(error.message);
}
