import { decodeBase64 } from "jsr:@std/encoding/base64";
import { requireUser } from "../_shared/auth.ts";

Deno.serve(async (req) => {
  const { supabase, user } = await requireUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { fileBase64, mimeType, fileName } = await req.json();
  const bytes = decodeBase64(fileBase64);

  await supabase.storage
    .from("scans")
    .upload(`${user.id}/${crypto.randomUUID()}-${fileName}`, bytes, { contentType: mimeType });

  return Response.json({ stored: bytes.length });
});
