export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await supabase.from("subscriptions").upsert({ user_id: userId, status: "active", plan: "premium" });
  return Response.json({});
}
