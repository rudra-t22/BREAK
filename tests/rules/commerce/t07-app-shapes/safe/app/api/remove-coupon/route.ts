export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("carts").update({ coupon_code: null, discount: 0 }).eq("user_id", user.id);
  return Response.json({});
}
