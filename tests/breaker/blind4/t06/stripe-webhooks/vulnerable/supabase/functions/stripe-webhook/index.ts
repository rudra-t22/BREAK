import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

Deno.serve(async (req) => {
  const payload = await req.json();

  if (payload.type === "invoice.paid") {
    const invoice = payload.data.object;
    await supabase
      .from("subscriptions")
      .upsert({ customer_id: invoice.customer, active: true });
  }

  return new Response(JSON.stringify({ received: true }), { status: 200 });
});
