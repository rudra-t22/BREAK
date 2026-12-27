"use server";

import { createClient } from "@/lib/supabase/server";

export async function signUp(formData: FormData) {
  const supabase = await createClient();
  const accountType = formData.get("type") === "seller" ? "seller" : "buyer";
  await supabase.auth.signUp({
    email: formData.get("email") as string,
    password: formData.get("password") as string,
    options: { data: { role: accountType } },
  });
}
