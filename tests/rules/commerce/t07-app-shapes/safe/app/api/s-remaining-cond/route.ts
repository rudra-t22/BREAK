export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("gift_cards").update({ balance: card.balance - amount }).eq("id", card.id).eq("balance", card.balance);
  return Response.json({});
}
