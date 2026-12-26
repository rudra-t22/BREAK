"use server";

import { redirect } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function completeOnboarding(values: { full_name: string; company: string }) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) redirect("/login");

  const { error } = await supabaseAdmin.from("profiles").upsert({
    id: data.user.id,
    ...values,
    onboarded: true,
  });
  if (error) throw error;
  redirect("/dashboard");
}
