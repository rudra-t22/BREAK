export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: c } = await supabase.from("coupons").select().eq("code", code).single();
  await supabase.from("carts").update({ coupon_code: c.code, discount: c.percent }).eq("user_id", user.id);
  return Response.json({});
}
