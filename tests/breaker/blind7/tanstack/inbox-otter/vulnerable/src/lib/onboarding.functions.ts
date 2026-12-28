import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireUser } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

const Onboarding = z.object({
  fullName: z.string().min(1).max(80),
  role: z.enum(["customer", "agent", "owner"]).default("customer"),
});

export const finishOnboarding = createServerFn({ method: "POST" })
  .middleware([requireUser])
  .inputValidator((input) => Onboarding.parse(input))
  .handler(async ({ data, context }) => {
    await supabaseAdmin.from("profiles").upsert({ id: context.userId, full_name: data.fullName });
    const { error } = await supabaseAdmin.from("user_roles").insert({ user_id: context.userId, role: data.role });
    if (error) throw new Error("Could not finish setup");
    return { ok: true };
  });
