import crypto from "node:crypto";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const raw = await request.text();
  const digest = Buffer.from(
    crypto.createHmac("sha256", process.env.LEMONSQUEEZY_WEBHOOK_SECRET!).update(raw).digest("hex"),
  );
  const given = Buffer.from(request.headers.get("x-signature") ?? "");
  if (given.length !== digest.length || !crypto.timingSafeEqual(digest, given)) {
    return new Response("Invalid signature", { status: 401 });
  }

  const payload = JSON.parse(raw);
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
