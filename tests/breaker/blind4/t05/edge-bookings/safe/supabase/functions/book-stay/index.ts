import Stripe from "npm:stripe@17";
import { requireUser } from "../_shared/auth.ts";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);

Deno.serve(async (req) => {
  const { supabase, user } = await requireUser(req);
  if (!user) return new Response("Unauthorized", { status: 401 });

  const payload = await req.json();
  const nights = Math.min(30, Math.max(1, Math.round(Number(payload.nights)) || 1));
  const { data: room } = await supabase
    .from("rooms")
    .select("nightly_cents, cleaning_cents")
    .eq("id", payload.roomId)
    .single();
  if (!room) return new Response("Not found", { status: 404 });

  const amount = room.cleaning_cents + room.nightly_cents * nights;
  const intent = await stripe.paymentIntents.create({ amount, currency: "eur", metadata: { user: user.id } });

  return Response.json({ clientSecret: intent.client_secret });
});
