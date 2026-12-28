import Stripe from "stripe";
import { createServiceClient } from "@/utils/supabase/server";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(request: Request) {
  const body = await request.text();
  let event: Stripe.Event;
  try {
    event = await stripe.webhooks.constructEventAsync(
      body,
      request.headers.get("stripe-signature")!,
      process.env.STRIPE_WEBHOOK_SECRET!
    );
  } catch {
    return new Response("Invalid signature", { status: 400 });
  }

  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    if (session.payment_status === "paid" && session.metadata) {
      const { courseId, studentId } = session.metadata;
      const { error } = await createServiceClient()
        .from("enrollments")
        .upsert({ course_id: courseId, student_id: studentId, status: "paid" });
      if (error) return new Response("Try again", { status: 500 });
    }
  }
  return new Response("ok");
}
