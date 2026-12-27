export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await supabase.from("orders").update({ status: "shipped" }).eq("id", orderId).eq("status", "paid");
  return Response.json({});
}
