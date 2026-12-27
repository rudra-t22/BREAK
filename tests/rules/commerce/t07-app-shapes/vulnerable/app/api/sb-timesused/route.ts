export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: c } = await supabase.from("discount_codes").select("*").eq("code", code).single();
  if (c.times_used >= c.max_uses) return new Response("no");
  await supabase.from("discount_codes").update({ times_used: c.times_used + 1 }).eq("id", c.id);
  return Response.json({});
}
