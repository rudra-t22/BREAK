export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("claims").insert({ user_id: user.id, description: "x" });
  return Response.json({});
}
