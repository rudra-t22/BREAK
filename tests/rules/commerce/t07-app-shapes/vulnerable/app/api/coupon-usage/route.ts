export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data } = await supabase.from("coupon_usages").select().eq("user_id", user.id);
  if (data.length) return new Response("no");
  await supabase.from("coupon_usages").insert({ user_id: user.id, coupon_id: code });
  return Response.json({});
}
