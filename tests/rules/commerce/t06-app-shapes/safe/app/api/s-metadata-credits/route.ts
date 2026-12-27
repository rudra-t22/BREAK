export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const s = await stripe.checkout.sessions.retrieve(sessionId);
  if (s.payment_status === "paid") await supabase.rpc("add_credits", { n: s.metadata.credits });
  return Response.json({});
}
