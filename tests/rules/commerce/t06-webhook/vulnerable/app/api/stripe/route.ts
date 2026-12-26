import { stripe } from "@/lib/stripe";

export async function POST(request: Request) {
  const body = await request.text();
  let event;
  if (process.env.STRIPE_WEBHOOK_SECRET) {
    const signature = request.headers.get("stripe-signature")!;
    event = stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET);
  } else {
    event = JSON.parse(body);
  }
  return Response.json({ received: event.type });
}
