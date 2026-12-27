export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("gift_cards").update({ used: false, redeemed_at: null }).eq("id", code);
  return Response.json({});
}
