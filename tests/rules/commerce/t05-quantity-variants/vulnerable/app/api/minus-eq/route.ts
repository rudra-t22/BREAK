export async function POST(req: Request) {
  const supabase = await createClient();
  const { points } = await req.json();
  wallet.points -= points;
  return Response.json({ ok: true });
}
