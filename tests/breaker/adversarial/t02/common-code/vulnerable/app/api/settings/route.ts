import { supabaseAdmin } from "@/lib/supabase/admin";

export async function GET(req: Request) {
  const userId = new URL(req.url).searchParams.get("userId");
  const { data } = await supabaseAdmin.from("user_settings").select("*").eq("user_id", userId);
  return Response.json(data);
}
