export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data } = await supabase.from("profiles").update({ has_claimed_bonus: true }).eq("id", user.id).eq("has_claimed_bonus", false).select();
  if (!data.length) return new Response("no");
  await supabase.rpc("add_credits", { n: 10 });
  return Response.json({});
}
