export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("subscriptions").insert({ user_id: user.id, plan: "free", status: "active" });
  return Response.json({});
}
