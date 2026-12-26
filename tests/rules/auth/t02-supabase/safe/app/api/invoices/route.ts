import { createClient } from "@/lib/supabase/server";

// The policy in the migration makes the database check the owner.
export async function GET(req: Request) {
  const id = new URL(req.url).searchParams.get("id");
  const supabase = await createClient();
  const { data } = await supabase.from("invoices").select().eq("id", id).single();
  return Response.json(data);
}
