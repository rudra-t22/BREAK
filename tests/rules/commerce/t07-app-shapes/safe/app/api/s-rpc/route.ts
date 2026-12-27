export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: ok } = await supabase.rpc("redeem_promo_code", { p_code: code });
  if (!ok) return new Response("no");
  return Response.json({});
}
