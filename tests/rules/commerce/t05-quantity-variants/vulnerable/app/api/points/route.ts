export async function POST(req: Request) {
  const supabase = await createClient();
  const { points } = await req.json();
  if (points > profile.points) return bad();
  await supabase.from("profiles").update({ points: profile.points - points }).eq("id", u);
  return Response.json({ ok: true });
}
