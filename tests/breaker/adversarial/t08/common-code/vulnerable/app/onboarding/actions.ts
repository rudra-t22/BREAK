"use server";

import { createClient } from "@/lib/supabase/server";

export async function finishOnboarding(formData: FormData) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  const updates = Object.fromEntries(formData);
  await supabase.from("profiles").upsert({ id: user!.id, ...updates });
}
