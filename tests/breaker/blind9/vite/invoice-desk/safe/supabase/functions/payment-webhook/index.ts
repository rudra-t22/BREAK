import Stripe from "https://esm.sh/stripe@16.12.0?target=deno";
import { adminClient } from "../_shared/clients.ts";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);

Deno.serve(async (req) => {
  let event;
  try {
    event = await stripe.webhooks.constructEventAsync(
      await req.text(),
      req.headers.get("stripe-signature")!,
      Deno.env.get("STRIPE_WEBHOOK_SECRET")!
    );
  } catch {
    return new Response("bad signature", { status: 400 });
  }
  if (event.type !== "checkout.session.completed") return new Response("ignored");

  const session = event.data.object;
  const db = adminClient();
  const { data: invoice } = await db.from("invoices").select("id, amount_cents").eq("id", session.metadata.invoice_id).single();
  if (!invoice || session.payment_status !== "paid" || session.amount_total !== invoice.amount_cents) {
    return new Response("ignored");
  }
  await db.from("payment_events").upsert({ id: event.id, invoice_id: invoice.id, payer_email: session.customer_details?.email });
  await db.from("invoices").update({ status: "paid" }).eq("id", invoice.id);
  return new Response("ok");
});
