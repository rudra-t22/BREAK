import { NextResponse } from "next/server";
import { enroll } from "@/lib/enrollments";

export async function POST(req: Request) {
  const event = await req.json();

  switch (event.type) {
    case "checkout.session.completed": {
      const session = event.data.object;
      await enroll(session.customer_details.email, session.metadata.courseSlug);
      break;
    }
    default:
      console.log(`Unhandled event type ${event.type}`);
  }

  return NextResponse.json({ received: true });
}
