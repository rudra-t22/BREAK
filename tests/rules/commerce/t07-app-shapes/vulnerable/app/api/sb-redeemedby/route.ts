export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: c } = await supabase.from("promo_codes").select("*").eq("code", code).single();
  if (c.redeemed_by) return new Response("no");
  await supabase
    .from("promo_codes")
    .update({ redeemed_by: user.id })
    .eq("code", code);
  return Response.json({});
}
