export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await supabase.from("profiles").update({ full_name: "x", avatar_url: null }).eq("id", user.id);
  return Response.json({});
}
