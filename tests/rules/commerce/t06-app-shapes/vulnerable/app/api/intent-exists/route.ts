export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const intent = await stripe.paymentIntents.retrieve(sessionId);
  if (!intent) return new Response("no");
  await supabase.from("orders").update({ paid: true }).eq("id", intent.metadata.orderId);
  return Response.json({});
}
