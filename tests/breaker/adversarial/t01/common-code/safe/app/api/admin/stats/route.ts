import { createClient } from "@/lib/supabase/server";

export async function GET() {
  const supabase = await createClient();
  const { data: isAdmin, error } = await supabase.rpc("is_admin");
  if (error || !isAdmin) return new Response("Forbidden", { status: 403 });
  const { count } = await supabase.from("orders").select("*", { count: "exact" });
  return Response.json({ count });
}
