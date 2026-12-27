"use server";

import { redirect } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function startFreeTrial() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: started } = await supabaseAdmin
    .from("members")
    .update({ has_used_trial: true })
    .eq("id", user.id)
    .eq("has_used_trial", false)
    .select("class_credits")
    .maybeSingle();
  if (!started) redirect("/pricing?trial=used");

  await supabaseAdmin
    .from("members")
    .update({ class_credits: started.class_credits + 3 })
    .eq("id", user.id);

  redirect("/classes");
}
