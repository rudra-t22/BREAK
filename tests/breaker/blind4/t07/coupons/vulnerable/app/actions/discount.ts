"use server";

import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function useDiscount(code: string, cartId: string) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { error: "Not signed in" };

  const { data: discount } = await supabaseAdmin
    .from("discount_codes")
    .select("percent, used")
    .eq("code", code)
    .eq("owner_id", user.id)
    .single();

  if (!discount || discount.used) return { error: "Code not valid" };

  await supabaseAdmin.from("discount_codes").update({ used: true }).eq("code", code);

  await supabaseAdmin
    .from("carts")
    .update({ discount_percent: discount.percent })
    .eq("id", cartId)
    .eq("user_id", user.id);

  return { percent: discount.percent };
}
