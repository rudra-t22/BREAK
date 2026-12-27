import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const formData = await request.formData();
  const file = formData.get("file") as File;
  const supabase = await createClient();
  await supabase.storage.from("docs").update("contract.pdf", file);
  return Response.json({ ok: true });
}
