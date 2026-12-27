export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await supabase.from("members").update({ is_premium: true }).eq("id", userId);
  return Response.json({});
}
