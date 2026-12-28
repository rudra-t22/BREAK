import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const uploadReceipt = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((form: FormData) => form)
  .handler(async ({ data, context }) => {
    const file = data.get("file") as File;
    const path = `${context.userId}/${crypto.randomUUID()}-${file.name}`;
    const { error } = await supabaseAdmin.storage.from("receipts").upload(path, file);
    if (error) throw new Error(error.message);
    return { path };
  });
