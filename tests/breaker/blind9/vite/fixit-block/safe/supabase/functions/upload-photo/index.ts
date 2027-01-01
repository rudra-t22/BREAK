import { headers, json, service, whoIs } from "../_shared/http.ts";

const PHOTO_TYPES: Record<string, string> = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  const user = await whoIs(req);
  if (!user) return json({ error: "sign in" }, 401);

  const form = await req.formData();
  const requestId = String(form.get("requestId"));
  const photo = form.get("photo");
  if (!(photo instanceof File)) return json({ error: "no photo" }, 400);

  const db = service();
  const { data: owned } = await db.from("repair_requests").select("id").eq("id", requestId).eq("resident_id", user.id).maybeSingle();
  if (!owned) return json({ error: "not found" }, 404);

  const extension = PHOTO_TYPES[photo.type];
  if (!extension || photo.size > 5 * 1024 * 1024) return json({ error: "JPG, PNG or WebP up to 5 MB" }, 415);
  const path = `${owned.id}/${crypto.randomUUID()}.${extension}`;
  const { error } = await db.storage.from("repair-photos").upload(path, photo, { contentType: photo.type });
  return error ? json({ error: "upload failed" }, 500) : json({ path });
});
