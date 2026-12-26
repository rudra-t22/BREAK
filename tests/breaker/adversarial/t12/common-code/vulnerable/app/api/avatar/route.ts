import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const formData = await request.formData();
  const file = formData.get("file") as File;
  const supabase = await createClient();
  if (file.size > 5 * 1024 * 1024) return new Response("Too big", { status: 413 });
  const ext = file.type.split("/")[1];
  await supabase.storage.from("avatars").upload(`${crypto.randomUUID()}.${ext}`, file);
  return Response.json({ ok: true });
}
