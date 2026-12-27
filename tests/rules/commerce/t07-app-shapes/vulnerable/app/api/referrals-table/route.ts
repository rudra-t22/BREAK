export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: ref } = await supabase.from("referral_codes").select("*").eq("code", code).single();
  const { data: ex } = await supabase.from("referrals").select().eq("referred_id", user.id).single();
  if (ex) return new Response("no");
  await supabase.from("referrals").insert({ referrer_id: ref.user_id, referred_id: user.id });
  await supabase.rpc("add_credits", { uid: ref.user_id, n: 100 });
  return Response.json({});
}
