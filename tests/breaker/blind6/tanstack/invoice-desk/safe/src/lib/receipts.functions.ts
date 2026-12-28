import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const uploadReceipt = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((form: FormData) => form)
  .handler(async ({ data, context }) => {
    const file = data.get("file") as File;
    const extensions: Record<string, string> = {
      "image/png": "png",
      "image/jpeg": "jpg",
      "application/pdf": "pdf",
    };
    const extension = extensions[file.type];
    if (!extension) throw new Error("Only PNG, JPEG or PDF receipts");
    if (file.size > 5 * 1024 * 1024) throw new Error("Receipt is larger than 5 MB");
    const path = `${context.userId}/${crypto.randomUUID()}.${extension}`;
    const { error } = await supabaseAdmin.storage
      .from("receipts")
      .upload(path, file, { contentType: file.type });
    if (error) throw new Error(error.message);
    return { path };
  });
