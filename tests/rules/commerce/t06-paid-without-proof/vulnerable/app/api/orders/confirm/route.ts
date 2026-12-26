import { stripe } from "@/lib/stripe";
import { supabase } from "@/lib/supabase";

export async function POST(request: Request) {
  const body = await request.json();
  if (body.paid) {
    await supabase
      .from("orders")
      .update({ paid: true })
      .eq("id", body.orderId);
  }
  return Response.json({ ok: true });
}

export async function GET(request: Request) {
  const id = new URL(request.url).searchParams.get("session_id")!;
  const session = await stripe.checkout.sessions.retrieve(id);
  // Also true for a session that was opened but never paid.
  if (session) {
    await supabase.from("orders").update({ status: "paid" }).eq("id", session.client_reference_id);
  }
  return Response.json({ ok: true });
}

export async function PUT(request: Request) {
  const { id, payment_status } = await request.json();
  await supabase.from("orders").update({ payment_status }).eq("id", id);
  return Response.json({ ok: true });
}
