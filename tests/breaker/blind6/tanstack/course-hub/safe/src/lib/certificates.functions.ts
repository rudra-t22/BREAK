import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const getCertificate = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(z.object({ certificateId: z.string() }))
  .handler(async ({ data, context }) => {
    const { data: certificate } = await supabaseAdmin
      .from("certificates")
      .select("student_name, student_email, score, issued_at")
      .eq("id", data.certificateId)
      .eq("user_id", context.userId)
      .single();
    return certificate;
  });
