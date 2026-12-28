import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

type ProfileUpdate = { display_name?: string; bio?: string; street?: string };

export const updateProfile = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: ProfileUpdate) => input)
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
