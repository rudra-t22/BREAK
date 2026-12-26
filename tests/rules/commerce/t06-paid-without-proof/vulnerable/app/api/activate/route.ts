import { supabase } from "@/lib/supabase";

export async function GET(request: Request) {
  const params = new URL(request.url).searchParams;
  const plan = params.get("plan");
  await supabase.from("profiles").update({ is_subscribed: true }).eq("id", params.get("id"));
  await supabase.from("orders").update({ status: "completed" }).eq("id", params.get("order"));
  await supabase.from("profiles").update({ plan }).eq("id", params.get("id"));
  return Response.json({ ok: true });
}
