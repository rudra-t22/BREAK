export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const u = await supabase.from("api_usage").select().eq("user_id", user.id).single();
  await supabase.from("api_usage").update({ usage_count: u.data.usage_count + 1 }).eq("user_id", user.id);
  return Response.json({});
}
