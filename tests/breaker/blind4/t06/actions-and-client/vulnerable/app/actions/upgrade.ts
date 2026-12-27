"use server";

import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export const activatePlan = async (plan: "pro" | "team") => {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return { ok: false };

  await supabaseAdmin.from("accounts").update({ plan, billing_state: "active" }).eq("owner_id", user.id);
  return { ok: true };
};
