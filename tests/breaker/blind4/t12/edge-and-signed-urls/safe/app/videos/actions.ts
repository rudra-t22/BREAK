"use server";

import { createClient } from "@/lib/supabase/server";

export async function createVideoUploadUrl(fileName: string) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");

  const path = `${user.id}/${crypto.randomUUID()}-${fileName.replace(/[^\w.-]/g, "_")}`;
  const { data, error } = await supabase.storage.from("videos").createSignedUploadUrl(path);
  if (error) throw error;

  return { path, token: data.token };
}
