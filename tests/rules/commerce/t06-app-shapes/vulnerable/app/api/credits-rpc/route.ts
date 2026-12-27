export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await supabase.rpc("add_credits", { user_id: userId, amount });
  return Response.json({});
}
