import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const payload = await request.json();
  const eventName = payload.meta.event_name;
  const userId = payload.meta.custom_data?.user_id;

  if (eventName === "order_created" || eventName === "subscription_created") {
    await supabaseAdmin
      .from("users")
      .update({ has_access: true, variant_id: payload.data.attributes.variant_id })
      .eq("id", userId);
  }

  return new Response("OK", { status: 200 });
}
