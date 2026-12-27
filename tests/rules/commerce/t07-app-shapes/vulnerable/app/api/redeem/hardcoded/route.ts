export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  if (code !== "WELCOME50") return new Response("no");
  await supabase.from("profiles").update({ credits: profile.credits + 50 }).eq("id", user.id);
  return Response.json({});
}
