export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: c } = await supabase.from("coupons").select().eq("code", code).single();
  if (!c.active) return new Response("no");
  const session = await stripe.checkout.sessions.create({ discounts: [{ coupon: c.id }] });
  await supabase.from("orders").insert({ user_id: user.id, total: 5, status: "pending" });
  return Response.json({});
}
