import Stripe from "stripe";
import { createClient } from "@/utils/supabase/server";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return Response.json({ error: "Log in to enroll" }, { status: 401 });

  const { courseId, title, price } = await request.json();

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    customer_email: data.user.email,
    line_items: [{ quantity: 1, price_data: { currency: "usd", unit_amount: price, product_data: { name: title } } }],
    metadata: { courseId, studentId: data.user.id },
    success_url: `${process.env.SITE_URL}/welcome?course=${courseId}`,
    cancel_url: `${process.env.SITE_URL}/`,
  });
  return Response.json({ url: session.url });
}
