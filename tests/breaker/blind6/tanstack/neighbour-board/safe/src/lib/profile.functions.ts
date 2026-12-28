import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

const profileUpdate = z.object({
  display_name: z.string().max(80).optional(),
  bio: z.string().max(500).optional(),
  street: z.string().max(120).optional(),
});

export const updateProfile = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(profileUpdate)
  .handler(async ({ data, context }) => {
    const { error } = await supabaseAdmin.from("profiles").update(data).eq("id", context.userId);
    if (error) throw new Error(error.message);
    return { ok: true };
  });

export const removePost = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: { postId: string }) => input)
  .handler(async ({ data, context }) => {
    const { data: me } = await supabaseAdmin
      .from("profiles")
      .select("is_admin")
      .eq("id", context.userId)
      .single();
    if (!me?.is_admin) throw new Error("Forbidden");
    await supabaseAdmin.from("posts").delete().eq("id", data.postId);
  });
