"use server";

import { revalidatePath } from "next/cache";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function saveAvatar(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Not signed in");

  const avatar = formData.get("avatar") as File;
  const { error } = await supabaseAdmin.storage
    .from("avatars")
    .upload(`${data.user.id}/avatar`, avatar, { upsert: true, contentType: avatar.type });
  if (error) throw error;
  revalidatePath("/account");
}
