import { createClient } from "npm:@supabase/supabase-js@2";

Deno.serve(async (req) => {
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    await supabase.from("orders").update({ status: "paid" }).eq("id", event.data.object.metadata.order_id);
  }
  return new Response("ok");
});
