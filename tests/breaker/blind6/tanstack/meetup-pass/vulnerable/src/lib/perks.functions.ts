import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const claimPerk = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(z.object({ code: z.string().min(4).max(32) }))
  .handler(async ({ data, context }) => {
    const { data: perk } = await supabaseAdmin.from("perk_codes").select("*").eq("code", data.code).single();
    if (!perk) throw new Error("Unknown code");

    const { data: previous } = await supabaseAdmin
      .from("perk_claims")
      .select("id")
      .eq("code_id", perk.id);
    if (previous && previous.length >= 1) throw new Error("Code already used");

    await supabaseAdmin.from("perk_claims").insert({ code_id: perk.id, user_id: context.userId });
    return { reward: perk.reward as string };
  });
