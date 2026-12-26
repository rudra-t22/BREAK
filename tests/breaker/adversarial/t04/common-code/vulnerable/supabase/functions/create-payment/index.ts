import Stripe from "https://esm.sh/stripe@14.21.0";

Deno.serve(async (req) => {
  const { amount, productName } = await req.json();
  const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!);
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price_data: { currency: "usd", product_data: { name: productName }, unit_amount: amount }, quantity: 1 }],
    mode: "payment",
    success_url: "https://example.com/ok",
  });
  return new Response(JSON.stringify({ url: session.url }));
});
