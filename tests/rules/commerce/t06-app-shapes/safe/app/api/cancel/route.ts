export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("subscriptions").update({ status: "canceled", cancel_at_period_end: true }).eq("user_id", user.id);
  return Response.json({});
}
