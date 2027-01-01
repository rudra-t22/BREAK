import { createClient } from "@/lib/supabase/server";
export async function GET() {
  const supabase = await createClient();
  const { data: allowed } = await supabase.rpc("is_admin");
  if (!allowed) return new Response(null, { status: 404 });
  const { data } = await supabaseAdmin.from("customers").select("email, phone");
  return Response.json(data);
}
