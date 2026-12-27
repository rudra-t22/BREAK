export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("promo_codes").update({ is_active: false }).lt("expires_at", new Date().toISOString());
  return Response.json({});
}
