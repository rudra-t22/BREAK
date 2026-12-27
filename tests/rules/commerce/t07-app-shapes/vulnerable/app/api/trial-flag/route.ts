export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { data: p } = await supabase.from("profiles").select("*").eq("id", user.id).single();
  if (p.has_used_trial) return new Response("no");
  await supabase.from("profiles").update({ has_used_trial: true, plan: "pro" }).eq("id", user.id);
  return Response.json({});
}
