"use server";

import { createClient } from "@/lib/supabase/server";

export async function updateBanner(formData: FormData) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");

  const banner = formData.get("banner") as File;
  if (!banner || banner.size === 0) return;

  const key = `${user.id}/banner-${Date.now()}`;
  await supabase.storage.from("banners").upload(key, banner, { contentType: banner.type });
  await supabase.from("profiles").update({ banner_path: key }).eq("id", user.id);
}
