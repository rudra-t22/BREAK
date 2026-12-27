import { NextRequest, NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

const ALLOWED = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);
const MAX_BYTES = 8 * 1024 * 1024;

export async function POST(req: NextRequest) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await req.formData();
  const caption = String(form.get("caption") ?? "").slice(0, 500);
  const photos = form.getAll("photos") as File[];
  if (photos.length > 4 || photos.some((p) => !ALLOWED.has(p.type) || p.size > MAX_BYTES)) {
    return NextResponse.json({ error: "Up to 4 images of 8 MB each" }, { status: 400 });
  }

  const urls: string[] = [];
  for (const photo of photos) {
    const key = `${user.id}/${crypto.randomUUID()}`;
    const bytes = await photo.arrayBuffer();
    await supabase.storage.from("post-images").upload(key, bytes, { contentType: photo.type });
    urls.push(key);
  }

  await supabase.from("posts").insert({ author_id: user.id, caption, images: urls });
  return NextResponse.json({ ok: true });
}
