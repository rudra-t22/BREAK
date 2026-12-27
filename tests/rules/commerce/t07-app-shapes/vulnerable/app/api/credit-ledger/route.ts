export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: promo } = await supabase.from("promos").select().eq("code", code).single();
  await supabase.from("credit_transactions").insert({ user_id: user.id, amount: promo.amount });
  return Response.json({});
}
