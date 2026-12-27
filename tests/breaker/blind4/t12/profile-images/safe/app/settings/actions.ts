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
  if (!["image/png", "image/jpeg"].includes(banner.type)) throw new Error("Unsupported image");
  if (banner.size > 4 * 1024 * 1024) throw new Error("Image too large");

  const key = `${user.id}/banner-${Date.now()}`;
  await supabase.storage.from("banners").upload(key, banner, { contentType: banner.type });
  await supabase.from("profiles").update({ banner_path: key }).eq("id", user.id);
}
