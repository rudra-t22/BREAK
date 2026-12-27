export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await requireAdmin();
  await supabase.from("coupons").update({ active: false }).eq("id", code);
  return Response.json({});
}
