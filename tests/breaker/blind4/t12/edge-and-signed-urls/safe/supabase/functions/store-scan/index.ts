import { decodeBase64 } from "jsr:@std/encoding/base64";
import { requireUser } from "../_shared/auth.ts";

const SCAN_TYPES = ["image/png", "image/jpeg", "application/pdf"];
const MAX_SCAN_BYTES = 6 * 1024 * 1024;

Deno.serve(async (req) => {
  const { supabase, user } = await requireUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { fileBase64, mimeType } = await req.json();
  if (!SCAN_TYPES.includes(mimeType)) return new Response("Unsupported type", { status: 415 });

  const bytes = decodeBase64(fileBase64);
  if (bytes.byteLength > MAX_SCAN_BYTES) return new Response("File too large", { status: 413 });

  await supabase.storage
    .from("scans")
    .upload(`${user.id}/${crypto.randomUUID()}`, bytes, { contentType: mimeType });

  return Response.json({ stored: bytes.length });
});
