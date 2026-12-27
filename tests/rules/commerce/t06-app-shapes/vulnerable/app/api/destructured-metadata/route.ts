export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { metadata } = await stripe.checkout.sessions.retrieve(sessionId);
  await supabase.from("orders").update({ status: "paid" }).eq("id", metadata.id);
  return Response.json({});
}
