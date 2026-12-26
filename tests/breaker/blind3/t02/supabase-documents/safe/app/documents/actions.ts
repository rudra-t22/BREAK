"use server";

import { revalidatePath } from "next/cache";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function renameDocument(documentId: string, title: string) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Not signed in");

  const { error } = await supabaseAdmin
    .from("documents")
    .update({ title: title.slice(0, 200) })
    .eq("id", documentId)
    .eq("user_id", data.user.id);
  if (error) throw error;
  revalidatePath("/documents");
}

export async function deleteDocument(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Not signed in");

  await supabaseAdmin
    .from("documents")
    .delete()
    .match({ id: String(formData.get("documentId")), user_id: data.user.id });
  revalidatePath("/documents");
}
