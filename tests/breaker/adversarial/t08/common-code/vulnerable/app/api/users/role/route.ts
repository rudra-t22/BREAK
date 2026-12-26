import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const { role } = await req.json();
  await supabaseAdmin.auth.admin.updateUserById(user.id, { app_metadata: { role } });
  return Response.json({ ok: true });
}
