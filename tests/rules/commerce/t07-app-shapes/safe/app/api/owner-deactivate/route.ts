export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("coupons").update({ is_active: false }).eq("id", code).eq("created_by", user.id);
  return Response.json({});
}
