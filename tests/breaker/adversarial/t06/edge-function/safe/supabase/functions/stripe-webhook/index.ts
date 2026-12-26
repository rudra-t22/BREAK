import Stripe from "npm:stripe@17";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);

Deno.serve(async (req) => {
  const event = await stripe.webhooks.constructEventAsync(
    await req.text(),
    req.headers.get("stripe-signature")!,
    Deno.env.get("STRIPE_WEBHOOK_SIGNING_SECRET")!,
  );
  console.log(event.type);
  return new Response("ok");
});
