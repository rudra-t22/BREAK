"use server";

import { revalidatePath } from "next/cache";
import { createClient } from "@/lib/supabase/server";

export async function saveVoiceNote(conversationId: string, formData: FormData) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { error: "Sign in" };

  const { data: member } = await supabase.from("members").select("id").eq("conversation_id", conversationId).eq("user_id", user.id).maybeSingle();
  if (!member) return { error: "Not your conversation" };

  const clip = formData.get("clip");
  if (!(clip instanceof File)) return { error: "No recording" };

  const target = `${conversationId}/${Date.now()}-${clip.name}`;
  await supabase.storage.from("voice-notes").upload(target, clip);
  await supabase.from("messages").insert({ conversation_id: conversationId, sender_id: user.id, audio_path: target });
  revalidatePath(`/messages/${conversationId}`);
}
