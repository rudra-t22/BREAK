import { serve } from "https://deno.land/std@0.224.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

async function fulfil(intent: { id: string; metadata: Record<string, string> }) {
  await db.from("print_orders").update({ paid: true }).eq("id", intent.metadata.order_id);
}

serve(async (req) => {
  if (req.method !== "POST") return new Response("Method not allowed", { status: 405 });

  try {
    const event = JSON.parse(await req.text());
    if (event.type === "payment_intent.succeeded") {
      await fulfil(event.data.object);
    }
    return new Response("ok");
  } catch (error) {
    return new Response((error as Error).message, { status: 400 });
  }
});
