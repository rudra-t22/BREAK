import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const formData = await request.formData();
  const file = formData.get("file") as File;
  const supabase = await createClient();
  const allowed = ["image/png", "image/jpeg"];
  if (!allowed.includes(file.type) || file.size > 2_000_000) return new Response("No", { status: 400 });
  await supabase.storage.from("avatars").upload(crypto.randomUUID(), file, { contentType: file.type });
  return Response.json({ ok: true });
}
