import { stripe } from "@/lib/stripe";

export async function POST(request: Request) {
  const { amount } = await request.json();
  if (!Number.isInteger(amount) || amount < 100) {
    return Response.json({ message: "The minimum is $1" }, { status: 400 });
  }
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    submit_type: "donate",
    line_items: [
      {
        price_data: { currency: "usd", product_data: { name: "Donation" }, unit_amount: amount },
        quantity: 1,
      },
    ],
  });
  return Response.json({ url: session.url });
}
