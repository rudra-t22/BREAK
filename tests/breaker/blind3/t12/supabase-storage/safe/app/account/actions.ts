"use server";

import { revalidatePath } from "next/cache";
import sharp from "sharp";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function saveAvatar(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Not signed in");

  const avatar = formData.get("avatar") as File;
  if (avatar.size > 4_000_000) throw new Error("Please choose a smaller image");

  const webp = await sharp(await avatar.arrayBuffer()).resize(256, 256).webp().toBuffer();
  const { error } = await supabaseAdmin.storage
    .from("avatars")
    .upload(`${data.user.id}/avatar.webp`, webp, { upsert: true, contentType: "image/webp" });
  if (error) throw error;
  revalidatePath("/account");
}
