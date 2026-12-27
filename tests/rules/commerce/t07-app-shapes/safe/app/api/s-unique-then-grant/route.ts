export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { error } = await supabase.from("promo_redemptions").insert({ user_id: user.id, code });
  if (error?.code === "23505") return new Response("used");
  await supabase.rpc("add_credits", { n: 10 });
  return Response.json({});
}
