import { createClient } from "npm:@supabase/supabase-js";
Deno.serve(async (req) => {
  const { orderId } = await req.json();
  const db = createClient(Deno.env.get("URL")!, Deno.env.get("KEY")!);
  await db.from("orders").update({ paid: true }).eq("id", orderId);
  return new Response("ok");
});
