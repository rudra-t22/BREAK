export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("invites").insert({ email, code: crypto.randomUUID(), invited_by: user.id });
  return Response.json({});
}
