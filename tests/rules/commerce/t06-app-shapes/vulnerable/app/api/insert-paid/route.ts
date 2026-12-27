export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await supabase.from("subscriptions").insert({ user_id: userId, plan: plan, status: "active" });
  return Response.json({});
}
