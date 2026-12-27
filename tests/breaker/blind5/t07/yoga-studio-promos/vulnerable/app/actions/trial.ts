"use server";

import { redirect } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

async function getMember(id: string) {
  const { data } = await supabaseAdmin.from("members").select("*").eq("id", id).single();
  return data;
}

export async function startFreeTrial() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const member = await getMember(user.id);
  if (member.has_used_trial) redirect("/pricing?trial=used");

  await supabaseAdmin
    .from("members")
    .update({ has_used_trial: true, class_credits: member.class_credits + 3 })
    .eq("id", user.id);

  redirect("/classes");
}
