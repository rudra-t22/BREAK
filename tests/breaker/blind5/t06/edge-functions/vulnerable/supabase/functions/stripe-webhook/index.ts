import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

Deno.serve(async (req) => {
  const { type, data } = await req.json();

  switch (type) {
    case "checkout.session.completed":
      await supabase
        .from("font_licenses")
        .update({ status: "paid" })
        .eq("checkout_session_id", data.object.id);
      break;
    default:
      console.log("Unhandled event", type);
  }

  return new Response(JSON.stringify({ received: true }), {
    headers: { "Content-Type": "application/json" },
  });
});
