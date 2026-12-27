export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("subscribers").update({ subscribed: true }).eq("email", email);
  return Response.json({});
}
