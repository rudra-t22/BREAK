import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { message } = await req.json();
  await supabase.from("chat_messages").insert({ role: message.role, content: message.content });
  return Response.json({ ok: true });
}
