"use server";

import { redirect } from "next/navigation";
import { supabaseForUser } from "@/lib/supabase";

export async function signUp(formData: FormData) {
  const supabase = await supabaseForUser();
  const { error } = await supabase.auth.signUp({
    email: String(formData.get("email")),
    password: String(formData.get("password")),
    options: {
      data: { display_name: String(formData.get("displayName") ?? "").slice(0, 60) },
    },
  });
  if (error) redirect("/signup?error=1");
  redirect("/");
}
