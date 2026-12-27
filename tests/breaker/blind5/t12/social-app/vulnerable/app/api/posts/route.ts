import { NextRequest, NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(req: NextRequest) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await req.formData();
  const caption = String(form.get("caption") ?? "").slice(0, 500);
  const photos = form.getAll("photos") as File[];

  const urls: string[] = [];
  for (const photo of photos) {
    const key = `${user.id}/${crypto.randomUUID()}-${photo.name}`;
    const bytes = await photo.arrayBuffer();
    await supabase.storage.from("post-images").upload(key, bytes, { contentType: photo.type });
    urls.push(key);
  }

  await supabase.from("posts").insert({ author_id: user.id, caption, images: urls });
  return NextResponse.json({ ok: true });
}
